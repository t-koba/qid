use super::*;
use qid_core::{state::SharedState, test_helpers};
use qid_crypto::LocalSigner;
use qid_storage::FileRepository;

async fn setup() -> Arc<SharedState<FileRepository>> {
    let path = std::env::temp_dir().join(format!("qid-directory-{}.json", ulid::Ulid::new()));
    let repo = Arc::new(FileRepository::new(path.to_str().unwrap()).await.unwrap());
    repo.migrate().await.unwrap();
    let signer = Arc::new(LocalSigner::from_secret("test", b"test-secret-for-tests"));
    Arc::new(
        SharedState::new(
            test_helpers::test_config(),
            repo,
            signer,
            serde_json::json!({}),
        )
        .unwrap(),
    )
}

fn hr_record(external_id: &str, user_name: &str, event: LifecycleEvent) -> HrRecord {
    HrRecord {
        external_id: external_id.to_string(),
        user_name: user_name.to_string(),
        email: None,
        display_name: None,
        department: None,
        manager_external_id: None,
        event,
    }
}
fn ldap_entry(dn: &str, uid: &str) -> LdapDirectoryEntry {
    LdapDirectoryEntry {
        dn: dn.to_string(),
        uid: uid.to_string(),
        mail: None,
        display_name: None,
        department: None,
        manager_dn: None,
        enabled: true,
    }
}

fn scim_user(id: &str) -> ScimUser {
    ScimUser {
        id: id.to_string(),
        realm_id: "corp".to_string(),
        external_id: None,
        user_name: format!("{id}@example.com"),
        name_json: serde_json::json!({}),
        emails_json: serde_json::json!([]),
        enterprise_json: serde_json::json!({}),
        custom_attributes: Default::default(),
        directory_provider_id: None,
        deprovisioned_at: None,
        active: true,
    }
}

fn scim_group(id: &str, members_json: serde_json::Value) -> ScimGroup {
    ScimGroup {
        external_id: None,
        id: id.to_string(),
        realm_id: "corp".to_string(),
        display_name: id.to_string(),
        members_json,
    }
}

mod directory_http_truthfulness {
    use super::*;
    use axum::{
        Router,
        body::Body,
        http::{Method, Request, StatusCode},
    };
    use http_body_util::BodyExt;
    use qid_core::config::{DirectoryConnectionConfig, DirectoryProviderConfig};
    use qid_core::models::{Admin, AdminElevation};
    use tower::ServiceExt;

    const ADMIN_SESSION_ID_HEADER: &str = "x-qid-admin-session-id";
    const CONFIGURED_PROVIDER_ID: &str = "ad-main";
    const CONFIGURED_CSV_PROVIDER_ID: &str = "hr-csv";
    const UNKNOWN_PROVIDER_ID: &str = "missing-provider";
    const DISABLED_PROVIDER_ID: &str = "ad-retired";

    fn provider(
        id: &str,
        provider_type: &str,
        enabled: bool,
        url: &str,
    ) -> DirectoryProviderConfig {
        DirectoryProviderConfig {
            webhook: None,
            id: id.to_string(),
            provider_type: provider_type.to_string(),
            enabled,
            connection: DirectoryConnectionConfig {
                url: url.to_string(),
                ..Default::default()
            },
            sync: Default::default(),
            attribute_mapping: Default::default(),
        }
    }

    async fn setup_routes() -> (Router, Arc<FileRepository>, String) {
        let path =
            std::env::temp_dir().join(format!("qid-directory-routes-{}.json", ulid::Ulid::new()));
        let repo = Arc::new(FileRepository::new(path.to_str().unwrap()).await.unwrap());
        repo.migrate().await.unwrap();
        let mut config = test_helpers::test_config();
        config.realms[0].tenant_id = Some("test".to_string());
        let mut main = provider(
            CONFIGURED_PROVIDER_ID,
            "active-directory",
            true,
            "ldap://ad.example.com",
        );
        main.connection.base_dn = Some("dc=example,dc=com".to_string());
        config.realms[0].protocols.directory.providers = vec![
            main,
            provider(
                CONFIGURED_CSV_PROVIDER_ID,
                "csv",
                true,
                "/var/lib/qid/hr/workforce.csv",
            ),
            provider(
                DISABLED_PROVIDER_ID,
                "ldap",
                false,
                "ldaps://retired.example.com",
            ),
        ];
        let signer = Arc::new(LocalSigner::from_secret("test", b"test-secret-for-tests"));
        let state =
            Arc::new(SharedState::new(config, repo, signer, serde_json::json!({})).unwrap());
        let repo = state.repo.clone();
        let now = qid_core::util::now_seconds();
        let admin = Admin {
            id: "directory-admin-id".to_string(),
            tenant_id: "test".to_string(),
            subject: "directory-admin".to_string(),
            roles: vec!["directory.admin".to_string()],
            created_at: now,
        };
        repo.upsert_admin(&admin).await.unwrap();
        repo.create_user(&qid_core::models::User {
            id: admin.subject.clone(),
            realm_id: "test".into(),
            email: None,
            email_verified: false,
            display_name: None,
            failed_login_attempts: 0,
            locked_until: None,
            org: None,
        })
        .await
        .unwrap();
        repo.create_session(&qid_core::models::Session {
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
        })
        .await
        .unwrap();
        let elevation = AdminElevation {
            id: format!("admin-session-{}", ulid::Ulid::new()),
            tenant_id: "test".to_string(),
            admin_id: admin.id.clone(),
            source_session_id: Some("source".into()),
            acr: Some("phr".to_string()),
            amr: vec!["webauthn".to_string()],
            elevation_expires_at: now + 300,
            created_at: now,
        };
        repo.store_admin_elevation(&elevation).await.unwrap();
        let app = directory_routes::<FileRepository>().with_state(state);
        (app, repo, elevation.id)
    }

    async fn directory_call(
        app: Router,
        method: Method,
        uri: &str,
        session: Option<&str>,
    ) -> (StatusCode, serde_json::Value) {
        let mut builder = Request::builder().method(method).uri(uri);
        if let Some(session) = session {
            builder = builder.header(ADMIN_SESSION_ID_HEADER, session);
        }
        let response = app
            .oneshot(builder.body(Body::empty()).unwrap())
            .await
            .unwrap();
        let status = response.status();
        let bytes = response.into_body().collect().await.unwrap().to_bytes();
        let body: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        (status, body)
    }

    #[tokio::test]
    async fn unsupported_provider_operations_return_501_without_inventing_state() {
        let (app, repo, session) = setup_routes().await;
        for (method, suffix, detail, fabricated) in [
            (Method::PATCH, "", "configuration", "connected"),
            (
                Method::POST,
                "/sync",
                "qid-worker directory-sync",
                "sync_triggered",
            ),
            (Method::GET, "/sync/status", "does not track", "idle"),
        ] {
            let (status, body) = directory_call(
                app.clone(),
                method.clone(),
                &format!("/directory/v1/providers/{CONFIGURED_PROVIDER_ID}{suffix}"),
                Some(&session),
            )
            .await;
            assert_eq!(status, StatusCode::NOT_IMPLEMENTED, "for {suffix}");
            assert_eq!(body["error"], "unsupported", "for {suffix}");
            assert_eq!(body["id"], CONFIGURED_PROVIDER_ID, "for {suffix}");
            assert!(
                body["detail"].as_str().unwrap().contains(detail),
                "501 detail must explain {detail}: {body}"
            );
            assert!(
                !body.to_string().contains(fabricated),
                "must not fabricate {fabricated}: {body}"
            );
            if method == Method::POST {
                let events = repo.list_audit_events(None, 100).await.unwrap();
                assert!(
                    events.is_empty(),
                    "unsupported sync must not record an audit event"
                );
            }
        }
    }

    #[tokio::test]
    async fn unknown_provider_returns_404_for_unsupported_operations() {
        let (app, _repo, session) = setup_routes().await;
        for (method, uri) in [
            (
                Method::GET,
                format!("/directory/v1/providers/{UNKNOWN_PROVIDER_ID}"),
            ),
            (
                Method::PATCH,
                format!("/directory/v1/providers/{UNKNOWN_PROVIDER_ID}"),
            ),
            (
                Method::POST,
                format!("/directory/v1/providers/{UNKNOWN_PROVIDER_ID}/sync"),
            ),
            (
                Method::GET,
                format!("/directory/v1/providers/{UNKNOWN_PROVIDER_ID}/sync/status"),
            ),
        ] {
            let (status, body) = directory_call(app.clone(), method, &uri, Some(&session)).await;
            assert_eq!(status, StatusCode::NOT_FOUND, "for {uri}");
            assert_eq!(body["error"], "provider not found", "for {uri}");
            assert_eq!(body["id"], UNKNOWN_PROVIDER_ID, "for {uri}");
        }
    }

    #[tokio::test]
    async fn the_provider_list_advertises_supported_pull_and_inbound_types() {
        let (app, _repo, session) = setup_routes().await;
        let (status, body) =
            directory_call(app, Method::GET, "/directory/v1/providers", Some(&session)).await;
        assert_eq!(status, StatusCode::OK);
        let supported = body["supported"]
            .as_array()
            .expect("the supported types are a list");
        let types: Vec<&str> = supported
            .iter()
            .filter_map(|value| value.as_str())
            .collect();
        assert_eq!(types, vec!["ldap", "active-directory", "csv", "webhook"]);
        // The list keeps the disabled providers, so the operator sees them.
        let listed = body["providers"]
            .as_array()
            .expect("the providers are a list");
        let entries: Vec<(&str, bool)> = listed
            .iter()
            .map(|provider| {
                (
                    provider["id"].as_str().unwrap_or_default(),
                    provider["enabled"].as_bool().unwrap_or_default(),
                )
            })
            .collect();
        assert!(entries.contains(&(CONFIGURED_PROVIDER_ID, true)));
        assert!(entries.contains(&(DISABLED_PROVIDER_ID, false)));
    }

    #[tokio::test]
    async fn get_provider_config_and_auth_boundaries_stay_intact() {
        let (app, _repo, session) = setup_routes().await;
        let (status, body) = directory_call(
            app.clone(),
            Method::GET,
            &format!("/directory/v1/providers/{CONFIGURED_PROVIDER_ID}"),
            Some(&session),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["id"], CONFIGURED_PROVIDER_ID);
        assert_eq!(body["type"], "active-directory");
        assert_eq!(body["url"], "ldap://ad.example.com");
        assert!(body.get("sync_interval_minutes").is_none());
        assert_eq!(body["deactivate_missing"], true);

        let (status, csv_body) = directory_call(
            app.clone(),
            Method::GET,
            &format!("/directory/v1/providers/{CONFIGURED_CSV_PROVIDER_ID}"),
            Some(&session),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(csv_body["deactivate_missing"], false);

        let (status, _) = directory_call(
            app,
            Method::POST,
            &format!("/directory/v1/providers/{CONFIGURED_PROVIDER_ID}/sync"),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
    }
}

mod lifecycle;
mod planning;
