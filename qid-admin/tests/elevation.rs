#![cfg(test)]

#[path = "support/webauthn_login.rs"]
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
#[path = "support/sqlite_fixture.rs"]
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

#[tokio::test]
async fn exchange_stores_only_server_provenance_and_bounded_assurance() {
    for sqlite in [false, true] {
        let mut config = test_config();
        config.realms[0].sessions.browser.cookie_name = "admin-browser".into();
        config.admin.security.max_elevation_seconds = 120;
        let f = Fixture::new(sqlite, config, Some("tenant")).await;
        // Default cookie name and elevation headers alone cannot authenticate.
        assert_eq!(
            f.request(
                EXCHANGE,
                Some(&format!("__Host-qid={SOURCE}")),
                Some("forged"),
                true,
                None
            )
            .await
            .status(),
            StatusCode::UNAUTHORIZED
        );
        for (id, idle, absolute) in [
            (SOURCE, 3600, 7200),
            ("idle-bound", 60, 90),
            ("absolute-bound", 90, 60),
        ] {
            let mut session = f.source.clone();
            if id != SOURCE {
                session.id = id.into();
                session.idle_expires_at = now_seconds() + idle;
                session.absolute_expires_at = now_seconds() + absolute;
                f.state.repo.create_session(&session).await.unwrap();
            }
            let previous_audit_ids = f
                .state
                .repo
                .list_audit_events(Some(&"test".into()), 500)
                .await
                .unwrap()
                .into_iter()
                .map(|event| event.id)
                .collect::<std::collections::HashSet<_>>();
            let response = f.exchange(id).await;
            assert_eq!(response.status(), StatusCode::OK);
            no_store(&response);
            let json = body(response).await;
            assert_eq!(json.as_object().unwrap().len(), 2);
            let bearer = json["admin_session_id"].as_str().unwrap();
            assert_ne!(bearer, id);
            let stored = f
                .state
                .repo
                .get_admin_elevation(bearer)
                .await
                .unwrap()
                .unwrap();
            assert_eq!(stored.source_session_id.as_deref(), Some(id));
            assert_eq!(stored.admin_id, f.admin.id);
            assert_eq!(stored.tenant_id, "tenant");
            assert_eq!(stored.acr, session.acr);
            assert_eq!(stored.amr, session.amr);
            assert_eq!(
                stored.elevation_expires_at,
                (stored.created_at + 120)
                    .min(session.idle_expires_at)
                    .min(session.absolute_expires_at)
            );
            assert_eq!(json["expires_at"], stored.elevation_expires_at);
            let events = f
                .state
                .repo
                .list_audit_events(Some(&"test".into()), 500)
                .await
                .unwrap();
            let event = events
                .iter()
                .find(|event| !previous_audit_ids.contains(&event.id))
                .unwrap();
            assert_eq!(event.action, "admin.elevation.issue.intent");
            assert_eq!(
                event.metadata_json["admin_session"]["elevation_expires_at"],
                stored.elevation_expires_at
            );
            assert_eq!(event.actor, "operator");
            assert_eq!(event.target_type, "admin");
            assert_eq!(event.target_id, "admin");
            assert_eq!(event.reason, "ticket-42");
            assert_eq!(
                event.metadata_json["operation"]["auth_time"],
                session.auth_time
            );
            let serialized = serde_json::to_string(&events).unwrap();
            assert!(!serialized.contains(bearer));
            assert!(!serialized.contains(id));
        }
        assert_eq!(f.elevation_count().await, 3);
        f.close().await;
    }
}

#[tokio::test]
async fn exchange_rejects_invalid_sources_and_ignores_caller_claims() {
    for sqlite in [false, true] {
        let f = Fixture::new(sqlite, test_config(), Some("tenant")).await;
        for (cookie, reason, status) in [
            (None, true, StatusCode::UNAUTHORIZED),
            (Some(f.cookie("missing")), true, StatusCode::UNAUTHORIZED),
            (Some(f.cookie(SOURCE)), false, StatusCode::BAD_REQUEST),
        ] {
            let response = f
                .request(EXCHANGE, cookie.as_deref(), None, reason, None)
                .await;
            assert_eq!(response.status(), status);
            no_store(&response);
        }
        for variant in [
            "expired-idle",
            "expired-absolute",
            "revoked",
            "no-lifetime",
            "wrong-realm",
            "wrong-user",
            "user-realm",
            "weak-acr",
            "weak-amr",
            "no-acr",
        ] {
            let mut session = f.source.clone();
            session.id = variant.into();
            match variant {
                "expired-idle" => session.idle_expires_at = now_seconds() - 1,
                "expired-absolute" => session.absolute_expires_at = now_seconds() - 1,
                "revoked" => session.revoked = true,
                "no-lifetime" => session.idle_expires_at = now_seconds(),
                "wrong-realm" => session.realm_id = "other".into(),
                "wrong-user" => session.user_id = "ordinary".into(),
                "user-realm" => session.user_id = "foreign".into(),
                "weak-acr" => session.acr = Some("pwd".into()),
                "weak-amr" => session.amr = vec!["pwd".into()],
                "no-acr" => session.acr = None,
                _ => unreachable!(),
            }
            // A real Admin for the foreign user isolates user-realm validation.
            if variant == "user-realm" {
                let mut admin = f.admin.clone();
                admin.id = "foreign-admin".into();
                admin.subject = "foreign".into();
                f.state.repo.upsert_admin(&admin).await.unwrap();
            }
            f.state.repo.create_session(&session).await.unwrap();
            let response = f.exchange(variant).await;
            assert_eq!(
                response.status(),
                StatusCode::UNAUTHORIZED,
                "{variant} sqlite={sqlite}"
            );
            no_store(&response);
        }
        // Even a stored realm and valid source do not enable an unconfigured path.
        let mut session = f.source.clone();
        session.id = "unconfigured-source".into();
        session.realm_id = "unconfigured".into();
        f.state.repo.create_session(&session).await.unwrap();
        assert_eq!(
            f.request(
                "/admin/api/v1/unconfigured/elevation",
                Some(&f.cookie(&session.id)),
                None,
                true,
                None
            )
            .await
            .status(),
            StatusCode::NOT_FOUND
        );
        assert_eq!(f.elevation_count().await, 0);
        assert!(
            f.state
                .repo
                .list_audit_events(None, 20)
                .await
                .unwrap()
                .is_empty()
        );
        f.close().await;
    }
}

#[tokio::test]
async fn exchange_requires_stored_tenant_and_admin_binding_not_config_fallback() {
    for sqlite in [false, true] {
        for binding in [None, Some("foreign-tenant")] {
            let mut config = test_config();
            config.realms[0].tenant_id = Some("tenant".into());
            let f = Fixture::new(sqlite, config, binding).await;
            assert_eq!(f.exchange(SOURCE).await.status(), StatusCode::UNAUTHORIZED);
            assert_eq!(f.elevation_count().await, 0);
            f.close().await;
        }
    }
}

#[tokio::test]
async fn exchange_keeps_current_roles_and_mutation_approval_policy() {
    for sqlite in [false, true] {
        let mut config = test_config();
        config.admin.security.require_approval = true;
        let f = Fixture::new(sqlite, config, Some("tenant")).await;
        let approval = AdminApproval {
            id: "approval".into(),
            tenant_id: "tenant".into(),
            approver_admin_id: f.admin.id.clone(),
            target_admin_id: f.admin.id.clone(),
            reason: Some("ticket-42".into()),
            approved_at: now_seconds(),
            expires_at: now_seconds() + 600,
            consumed: false,
        };
        f.state.repo.store_admin_approval(&approval).await.unwrap();
        let response = f
            .request(
                EXCHANGE,
                Some(&f.cookie(SOURCE)),
                None,
                true,
                Some(&approval.id),
            )
            .await;
        assert_eq!(response.status(), StatusCode::OK);
        let json = body(response).await;
        let bearer = json["admin_session_id"].as_str().unwrap();
        assert!(
            !f.state
                .repo
                .get_admin_approval(&approval.id)
                .await
                .unwrap()
                .unwrap()
                .consumed
        );
        assert_eq!(
            f.request(MUTATION, None, Some(bearer), true, None)
                .await
                .status(),
            StatusCode::UNAUTHORIZED
        );
        assert!(
            !f.state
                .repo
                .get_session("target")
                .await
                .unwrap()
                .unwrap()
                .revoked
        );
        // Remove the role after issuance: a valid elevation and approval are insufficient.
        let mut admin = f.admin.clone();
        admin.roles.clear();
        f.state.repo.upsert_admin(&admin).await.unwrap();
        assert_eq!(
            f.request(MUTATION, None, Some(bearer), true, Some(&approval.id))
                .await
                .status(),
            StatusCode::UNAUTHORIZED
        );
        assert!(
            !f.state
                .repo
                .get_admin_approval(&approval.id)
                .await
                .unwrap()
                .unwrap()
                .consumed
        );
        assert!(
            !f.state
                .repo
                .get_session("target")
                .await
                .unwrap()
                .unwrap()
                .revoked
        );
        f.state.repo.upsert_admin(&f.admin).await.unwrap();
        assert_eq!(
            f.request(MUTATION, None, Some(bearer), true, Some(&approval.id))
                .await
                .status(),
            StatusCode::NO_CONTENT
        );
        assert!(
            f.state
                .repo
                .get_admin_approval(&approval.id)
                .await
                .unwrap()
                .unwrap()
                .consumed
        );
        f.close().await;
    }
}

#[tokio::test]
async fn exchange_and_authorization_share_configured_assurance() {
    for sqlite in [false, true] {
        for require_step_up in [true, false] {
            let mut config = test_config();
            config.admin.security.require_step_up = require_step_up;
            config.admin.security.required_acr = "custom-strong".into();
            config.admin.security.required_amr = vec!["custom-method".into()];
            let f = Fixture::new(sqlite, config, Some("tenant")).await;
            if require_step_up {
                assert_eq!(f.exchange(SOURCE).await.status(), StatusCode::UNAUTHORIZED);
            }
            let mut session = f.source.clone();
            session.id = "custom-source".into();
            session.acr = if require_step_up {
                Some("custom-strong".into())
            } else {
                None
            };
            session.amr = if require_step_up {
                vec!["custom-method".into()]
            } else {
                vec!["pwd".into()]
            };
            f.state.repo.create_session(&session).await.unwrap();
            let response = f.exchange(&session.id).await;
            assert_eq!(response.status(), StatusCode::OK);
            let json = body(response).await;
            let bearer = json["admin_session_id"].as_str().unwrap();
            assert_eq!(
                f.request(MUTATION, None, Some(bearer), true, None)
                    .await
                    .status(),
                StatusCode::NO_CONTENT
            );
            f.close().await;
        }
    }
}

#[tokio::test]
async fn fail_closed_audit_failure_precedes_elevation_persistence() {
    let mut config = test_config();
    config.admin.audit_fail_closed = true;
    let f = Fixture::new(true, config, Some("tenant")).await;
    let mut conn = SqliteConnection::connect(&f.location).await.unwrap();
    sqlx::query("CREATE TRIGGER reject_elevation_audit BEFORE INSERT ON audit_events BEGIN SELECT RAISE(FAIL, 'deterministic audit failure'); END").execute(&mut conn).await.unwrap();
    let response = f.exchange(SOURCE).await;
    assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
    no_store(&response);
    assert_eq!(f.elevation_count().await, 0);
    assert!(
        f.state
            .repo
            .list_audit_events(None, 20)
            .await
            .unwrap()
            .is_empty()
    );
    sqlx::query("DROP TRIGGER reject_elevation_audit")
        .execute(&mut conn)
        .await
        .unwrap();
    conn.close().await.unwrap();
    assert_eq!(f.exchange(SOURCE).await.status(), StatusCode::OK);
    assert_eq!(f.elevation_count().await, 1);
    f.close().await;
}

#[tokio::test]
async fn real_webauthn_login_can_obtain_elevation_but_weaker_login_cannot() {
    for sqlite in [false, true] {
        let mut config = test_config();
        config.realms[0].authentication.passkeys.enabled = true;
        // Keep synthetic credential creation fast without changing production defaults.
        config.realms[0].authentication.password.argon2id.memory_kib = 8;
        config.realms[0].authentication.password.argon2id.time_cost = 1;
        config.realms[0]
            .authentication
            .password
            .argon2id
            .parallelism = 1;
        let f = Fixture::new(sqlite, config, Some("tenant")).await;
        let mut user = f
            .state
            .repo
            .get_user_by_id("operator")
            .await
            .unwrap()
            .unwrap();
        let email = "operator@example.com".to_string();
        user.email = Some(email.clone());
        user.email_verified = true;
        f.state.repo.update_user(&user, None).await.unwrap();
        f.state
            .repo
            .store_password_credential(&PasswordCredential {
                user_id: user.id.clone(),
                hash: hash_password_with_params(
                    "correct horse battery staple",
                    &Argon2idParams::new(8, 1, 1),
                )
                .unwrap(),
                algorithm: ARGON2ID_ALGORITHM.into(),
            })
            .await
            .unwrap();

        // The weak login is a real password authentication through qid-session,
        // not a hand-built Session; it also supplies the login session WebAuthn
        // enrollment requires. Both logins use the admin router's repository.
        let auth = webauthn_login::auth_router(&f.state);
        let (weak_cookie, weak_id) =
            webauthn_login::password_login(&auth, "correct horse battery staple").await;
        let weak = f.state.repo.get_session(&weak_id).await.unwrap().unwrap();
        assert_eq!(weak.acr.as_deref(), Some("urn:qid:acr:password"));
        assert_eq!(weak.amr, ["pwd"]);
        webauthn_login::register(&auth, &weak_cookie).await;
        let (strong_cookie, strong_id) = webauthn_login::webauthn_login(&auth).await;
        drop(auth);
        let strong = f.state.repo.get_session(&strong_id).await.unwrap().unwrap();
        assert_eq!(strong.acr.as_deref(), Some("phr"));
        assert_eq!(strong.amr, ["webauthn"]);
        assert_ne!(strong_id, weak_id);

        // No caller-supplied assurance headers: only the production cookies
        // reach the exchange, under the same admin security configuration.
        let exchange = |cookie: String| async {
            let request = Request::builder()
                .method("POST")
                .uri(EXCHANGE)
                .header("content-type", "application/json")
                .header("cookie", cookie)
                .header("x-qid-admin-reason", "real-login")
                .body(Body::from("{}"))
                .unwrap();
            admin_routes(&f.state.paths)
                .with_state(f.state.clone())
                .oneshot(request)
                .await
                .unwrap()
        };
        let response = exchange(weak_cookie).await;
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        no_store(&response);
        assert_eq!(f.elevation_count().await, 0);

        let response = exchange(strong_cookie).await;
        assert_eq!(
            response.status(),
            StatusCode::OK,
            "a real configured strong-auth login must obtain elevation"
        );
        no_store(&response);
        let json = body(response).await;
        let bearer = json["admin_session_id"].as_str().unwrap();
        let stored = f
            .state
            .repo
            .get_admin_elevation(bearer)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            stored.source_session_id.as_deref(),
            Some(strong_id.as_str())
        );
        assert_eq!(stored.admin_id, f.admin.id);
        assert_eq!(stored.acr.as_deref(), Some("phr"));
        assert_eq!(stored.amr, ["webauthn"]);
        assert_eq!(f.elevation_count().await, 1);
        f.close().await;
    }
}

#[tokio::test]
async fn ciam_attestation_requires_trusted_directory_admin_and_exact_account() {
    for (enabled, trusted) in [(true, "operator"), (false, "admin"), (true, "admin")] {
        let mut config = test_config();
        let ciam = &mut config.realms[0].protocols.ciam;
        ciam.identity_proofing = enabled;
        ciam.attestation.trusted_admin_ids = vec![trusted.into()];
        ciam.attestation.allowed_frameworks = vec!["local".into()];
        ciam.attestation.allowed_claims = vec!["name".into()];
        let f = Fixture::new(false, config, Some("tenant")).await;
        let session = body(f.exchange(SOURCE).await).await;
        let bearer = session["admin_session_id"].as_str().unwrap();
        let send = |user: &str, data: Option<String>| {
            let request = Request::builder()
                .method(if data.is_some() { "PUT" } else { "DELETE" })
                .uri(format!("/admin/api/v1/test/users/{user}/attestation"))
                .header("content-type", "application/json")
                .header("x-qid-admin-session-id", bearer)
                .header("x-qid-admin-reason", "ticket-42")
                .body(Body::from(data.unwrap_or_default()))
                .unwrap();
            let app = admin_routes(&f.state.paths).with_state(f.state.clone());
            async move {
                let response = app.oneshot(request).await.unwrap();
                let status = response.status();
                let bytes = axum::body::to_bytes(response.into_body(), 4096)
                    .await
                    .unwrap();
                assert!(!String::from_utf8_lossy(&bytes).contains("private-value"));
                status
            }
        };
        let now = now_seconds();
        let payload = json!({"trust_framework":"local", "expires_at_epoch_seconds":now+600,"claims":{"name":"private-value"}}).to_string();
        let put = |data| send("ordinary", Some(data));
        assert_eq!(put(payload.clone()).await, StatusCode::UNAUTHORIZED);
        let mut admin = f.admin.clone();
        admin.roles.push("directory.admin".into());
        f.state.repo.upsert_admin(&admin).await.unwrap();
        if !enabled || trusted != admin.id {
            assert_eq!(put(payload.clone()).await, StatusCode::FORBIDDEN);
            assert_eq!(
                send("ordinary", None).await,
                if enabled {
                    StatusCode::FORBIDDEN
                } else {
                    StatusCode::NO_CONTENT
                }
            );
        } else {
            assert_eq!(
                send("operator", Some(payload.clone())).await,
                StatusCode::FORBIDDEN
            );
            assert_eq!(
                send("foreign", Some(payload.clone())).await,
                StatusCode::NOT_FOUND
            );
            for invalid in [
                payload.replace("local", "Local"),
                payload.replace("name", "email"),
            ] {
                assert_eq!(put(invalid).await, StatusCode::FORBIDDEN);
            }
            for invalid in [
                payload.replace("\"name\":", "\"name\":\"duplicate\",\"name\":"),
                payload.replace("\"claims\":", "\"verified_at_epoch_seconds\":1,\"claims\":"),
                payload.replace(&(now + 600).to_string(), "0"),
                payload.replace(&(now + 600).to_string(), "\"private-value\""),
                payload.replace("\"private-value\"", "true"),
            ] {
                assert_eq!(put(invalid).await, StatusCode::BAD_REQUEST);
            }
            let realm = "test".into();
            for empty in [false, true] {
                let data = if empty {
                    payload.replace("\"name\":\"private-value\"", "")
                } else {
                    payload.clone()
                };
                assert_eq!(put(data).await, StatusCode::NO_CONTENT);
                let stored = f
                    .state
                    .repo
                    .current_ciam_attestation(&realm, "ordinary", now_seconds())
                    .await
                    .unwrap()
                    .unwrap();
                assert!(stored.verified_at_epoch_seconds >= now);
                assert_eq!(stored.claims.is_empty(), empty);
            }
            assert_eq!(send("ordinary", None).await, StatusCode::NO_CONTENT);
            assert!(
                f.state
                    .repo
                    .current_ciam_attestation(&realm, "ordinary", now_seconds())
                    .await
                    .unwrap()
                    .is_none()
            );
            let events = f
                .state
                .repo
                .list_audit_events(Some(&realm), 20)
                .await
                .unwrap();
            assert!(
                !serde_json::to_string(&events)
                    .unwrap()
                    .contains("private-value")
            );
            for (action, count) in [("ciam.attestation.put", 2), ("ciam.attestation.revoke", 1)] {
                assert_eq!(
                    events
                        .iter()
                        .filter(|e| e.action == action
                            && e.target_type == "user"
                            && e.target_id == "ordinary")
                        .count(),
                    count
                );
            }
        }
        f.close().await;
    }
}
