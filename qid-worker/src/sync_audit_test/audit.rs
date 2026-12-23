use super::*;

#[tokio::test]
async fn directory_sync_reports_failed_audit_without_losing_deactivation() {
    crate::test_support::with_repo(async |repo, dir| {
        let db_path = dir.join("test.db");
        repo.create_realm(
            &"default".into(),
            &"corp".into(),
            "https://id.example.com/realms/corp",
            None,
        )
        .await
        .expect("create realm");
        let trigger_url = format!("sqlite:{}?mode=rwc", db_path.display());
        let pool = sqlx::sqlite::SqlitePool::connect(&trigger_url)
            .await
            .expect("trigger pool");
        sqlx::query("CREATE TRIGGER fail_audit BEFORE INSERT ON audit_events BEGIN SELECT RAISE(ABORT, 'injected audit failure'); END;").execute(&pool).await.expect("create trigger");
        pool.close().await;
        repo.create_scim_user(&qid_core::models::ScimUser {
            id: "user-1".to_string(),
            realm_id: "corp".to_string(),
            external_id: Some("cn=alice,dc=example,dc=com".to_string()),
            user_name: "alice".to_string(),
            name_json: serde_json::json!({}),
            emails_json: serde_json::json!([]),
            enterprise_json: serde_json::json!({}),
            custom_attributes: Default::default(),
            directory_provider_id: Some("corp-ldap".to_string()),
            deprovisioned_at: None,
            active: true,
        })
        .await
        .expect("seed user");
        let cfg_path = dir.join("qid.yaml");
        std::fs::write(&cfg_path, format!("server:\n  listen: \"127.0.0.1:0\"\n  public_base_url: \"https://id.example.com\"\nstorage:\n  primary:\n    url: {}\nrealms:\n  - id: corp\n    issuer: \"https://id.example.com/realms/corp\"\n    protocols:\n      directory:\n        enabled: true\n        providers:\n          - id: corp-ldap\n            type: ldap\n            enabled: true\n            connection:\n              url: \"ldap://dir.invalid\"\n", serde_json::to_string(&db_path.to_string_lossy()).expect("store url"))).expect("write config");
        let config = qid_core::config::QidConfig::from_file(cfg_path.to_str().expect("cfg path"))
            .expect("config");
        let any = Arc::new(AnyRepository::Sql(repo));
        let report = crate::sync::run_directory_sync_job_with_connector(
            any.clone(),
            &config,
            crate::DirectorySyncJobConfig {
                realm_id: "corp".to_string(),
                provider_id: "corp-ldap".to_string(),
                actor: "qid-worker".to_string(),
                reason: "audit failure regression".to_string(),
                now_epoch: 100,
                record_audit_event: true,
                dry_run: false,
            },
            Box::new(|| Box::new(StubDirectoryConnector::returning(Vec::new()))),
        )
        .await
        .expect("sync job");
        assert_eq!(report.status, crate::DirectorySyncJobStatus::Completed);
        assert_eq!(report.deactivated, 1);
        assert!(report.audit_event_id.is_none());
        assert_eq!(report.errors.len(), 1);
        let msg = report.errors.join("\n").to_lowercase();
        assert!(
            msg.contains("audit") && msg.contains("persist"),
            "missing audit persistence: {}",
            report.errors.join(";")
        );
        assert!(
            msg.contains("may already have occurred"),
            "missing prior-mutation caveat: {}",
            report.errors.join(";")
        );
        let user = any
            .get_scim_user("user-1")
            .await
            .expect("get user")
            .expect("user exists");
        assert!(
            !user.active,
            "seeded user must be deactivated before audit failure"
        );
        let events = any
            .list_audit_events(
                Some(&qid_core::tenant::RealmId::from("corp".to_string())),
                10,
            )
            .await
            .expect("list audit");
        assert!(events.is_empty(), "no audit event must persist");
        let any = Arc::try_unwrap(any).unwrap_or_else(|_| panic!("single owner"));
        match any {
            AnyRepository::Sql(r) => r.close().await,
            _ => panic!("expected sql repository"),
        }
    }).await;
}
