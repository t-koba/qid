use super::*;

#[tokio::test]
async fn directory_sync_never_polls_an_inbound_webhook() {
    crate::test_support::with_repo(async |repo, dir| {
        let (repo, mut config) = sync_fixture(repo, &dir).await;
        let provider = &mut config.realms[0].protocols.directory.providers[0];
        provider.provider_type = "webhook".into();
        provider.connection = Default::default();
        provider.sync = Default::default();
        let result = crate::sync::run_directory_sync_job_with_connector(
            repo.clone(),
            &config,
            sync_job_config(),
            Box::new(|| panic!("webhook must never construct an LDAP connector")),
        )
        .await;
        assert!(matches!(result, Err(QidError::Config { .. })));
        assert!(
            repo.list_scim_users(&"corp".into())
                .await
                .unwrap()
                .is_empty()
        );
        assert!(
            repo.get_hr_receipt("corp", "corp-ldap")
                .await
                .unwrap()
                .is_none()
        );
        let any = Arc::try_unwrap(repo).unwrap_or_else(|_| panic!("repository reference leaked"));
        if let AnyRepository::Sql(r) = any {
            r.close().await;
        }
    })
    .await;
}
