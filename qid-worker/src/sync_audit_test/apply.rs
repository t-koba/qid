use super::*;

#[tokio::test]
async fn a_directory_sync_applies_the_entries_the_connector_returns() {
    crate::test_support::with_repo(async |repo, dir| {
        let (any, config) = sync_fixture(repo, &dir).await;
        let report = crate::sync::run_directory_sync_job_with_connector(
            any.clone(),
            &config,
            sync_job_config(),
            Box::new(|| {
                Box::new(StubDirectoryConnector::returning(vec![
                    LdapDirectoryEntry {
                        dn: "uid=alice,ou=people,dc=example,dc=com".to_string(),
                        uid: "alice".to_string(),
                        mail: Some("alice@example.com".to_string()),
                        display_name: Some("Alice Example".to_string()),
                        department: Some("Engineering".to_string()),
                        manager_dn: None,
                        enabled: true,
                    },
                ]))
            }),
        )
        .await
        .expect("sync job");

        assert_eq!(report.status, crate::DirectorySyncJobStatus::Completed);
        assert_eq!(report.created, 1);
        let users = any
            .list_scim_users(&qid_core::tenant::RealmId::from("corp".to_string()))
            .await
            .expect("list users");
        let user = users
            .iter()
            .find(|user| user.user_name == "alice")
            .expect("the directory entry became a user");
        assert_eq!(user.directory_provider_id.as_deref(), Some("corp-ldap"));
    })
    .await;
}
