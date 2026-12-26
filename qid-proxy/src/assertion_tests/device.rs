use super::super::*;
use super::*;
/// Scoped store path for a file-repository fixture: dropping the returned

#[tokio::test]
async fn assertion_device_context_without_devices_stays_unknown() -> anyhow::Result<()> {
    let (_temp_dir, path) = test_store()?;
    let repo = qid_storage::FileRepository::new(path.to_str().expect("valid temp path")).await?;
    repo.migrate().await?;
    let user = User {
        id: "usr_no_devices".to_string(),
        realm_id: "test".to_string(),
        email: None,
        email_verified: false,
        display_name: None,
        failed_login_attempts: 0,
        locked_until: None,
        org: None,
    };

    let context = assertion_device_context(&repo, &user).await?;
    assert_eq!(context.id, None);
    assert!(context.posture.is_empty());
    assert_eq!(context.trust_level, "unknown");
    Ok(())
}

#[tokio::test]
async fn assertion_device_context_propagates_device_storage_error() -> anyhow::Result<()> {
    let (_temp_dir, path) = test_store()?;
    let inner = qid_storage::FileRepository::new(path.to_str().expect("valid temp path")).await?;
    inner.migrate().await?;
    let user = User {
        id: "usr_device_error".to_string(),
        realm_id: "test".to_string(),
        email: None,
        email_verified: false,
        display_name: None,
        failed_login_attempts: 0,
        locked_until: None,
        org: None,
    };
    let repo = DeviceErrorRepository { inner };

    let err = assertion_device_context(&repo, &user)
        .await
        .expect_err("device storage failure must propagate");
    assert!(
        matches!(&err, QidError::Storage { message } if message.contains("injected device repository outage")),
        "unexpected error: {err}"
    );

    Ok(())
}

#[tokio::test]
async fn assertion_issuance_fails_closed_on_device_storage_error() -> anyhow::Result<()> {
    let mut config = qid_core::test_helpers::test_config();
    config.realms[0].pep_registrations.enabled = true;
    config.realms[0].pep_registrations.registrations =
        vec![qid_core::config::PepRegistrationConfig {
            name: "egress-main".to_string(),
            audience: Some("urn:qid:pep:qpx:test/egress-main".to_string()),
            capabilities: Vec::new(),
            assertion: qid_core::config::ProxyAssertionConfig::default(),
            decision: qid_core::config::PepDecisionConfig::default(),
            auth: qid_core::config::PepRegistrationAuthConfig::default(),
        }];
    let (_temp_dir, path) = test_store()?;
    let repo = qid_storage::FileRepository::new(path.to_str().expect("valid temp path")).await?;
    repo.migrate().await?;
    let user = User {
        id: "usr_device_error".to_string(),
        realm_id: "test".to_string(),
        email: None,
        email_verified: false,
        display_name: None,
        failed_login_attempts: 0,
        locked_until: None,
        org: None,
    };
    repo.create_user(&user).await?;
    let session = Session {
        realm_id: user.realm_id.clone(),
        user_id: user.id.clone(),
        ..session(qid_core::util::now_seconds())
    };
    repo.create_session(&session).await?;
    let device_repo = DeviceErrorRepository {
        inner: repo.clone(),
    };
    let state = SharedState::new_with_pep_assertion_signers(
        config,
        Arc::new(repo),
        Arc::new(qid_crypto::LocalSigner::from_secret(
            "oidc",
            b"test-oidc-key",
        )),
        std::collections::BTreeMap::from([(
            "test".to_string(),
            Arc::new(qid_crypto::LocalSigner::from_secret("pep", b"test-pep-key"))
                as Arc<dyn qid_core::jwt::Signer>,
        )]),
        serde_json::json!({}),
    )?;
    let request = AssertionRequest {
        edge: Some("egress-main".to_string()),
        session: Some(session.id),
        access_token: None,
    };

    let result = do_issue_assertion(
        &state,
        "test",
        &request,
        &HeaderMap::new(),
        "/pep/test/assertion",
        &device_repo,
    )
    .await;
    drop(state);
    drop(device_repo);

    let err = match result {
        Err(err) => err,
        Ok(_) => panic!("assertion issued despite device storage failure"),
    };
    assert!(
        matches!(&err, QidError::Storage { message } if message.contains("injected device repository outage")),
        "unexpected error: {err}"
    );
    Ok(())
}
