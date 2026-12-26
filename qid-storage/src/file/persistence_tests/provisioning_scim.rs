use super::super::*;
use super::support::*;

#[tokio::test]
async fn federated_provisioning_rolls_back_file_write_then_retries() {
    let (file, repo) = TestFile::new().await;
    let provisioning = crate::federated_provisioning_tests::Provisioning::setup(&repo).await;
    let before = tokio::fs::read(&file.0).await.unwrap();
    let (reached, resume) = pause_next_write(&repo, true);
    let mut attempt = Box::pin(provisioning.run(&repo));
    assert_pending(attempt.as_mut()).await;
    complete(reached).await.unwrap();
    let tmp = file.0.with_added_extension("stage").join("current.tmp");
    let staged = decode_current_store_bytes(&tokio::fs::read(&tmp).await.unwrap());
    assert!(staged.users.contains_key(&provisioning.user.id));
    assert!(
        staged
            .ciam_identity_links
            .contains_key(&provisioning.link.id)
    );
    assert_eq!(staged.audit_events.len(), 3);
    assert!(repo.store.try_read().is_err());
    resume.send(()).unwrap();
    assert!(matches!(
        complete(attempt).await,
        Err(QidError::Internal { .. })
    ));

    provisioning.assert_state(&repo, false).await;
    assert_eq!(tokio::fs::read(&file.0).await.unwrap(), before);
    assert!(!tmp.exists());
    provisioning.run(&repo).await.unwrap();
    drop(repo);
    provisioning.assert_state(&file.reopen().await, true).await;
}

#[tokio::test]
async fn failed_dcr_iat_write_rolls_back_the_client_and_use() {
    use crate::DcrInitialAccessTokenUse;
    use std::num::NonZeroU32;

    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("store.json");
    let repo = FileRepository::new(file.to_str().unwrap()).await.unwrap();
    let realm = RealmId::from("realm");
    let client: Client = serde_json::from_value(serde_json::json!({
        "id": "record", "realm_id": "realm", "client_id": "public", "client_type": "public",
        "redirect_uris": [], "grant_types": [],
    }))
    .unwrap();
    let usage = Some(DcrInitialAccessTokenUse {
        fingerprint: [17; 32],
        expires_at: qid_core::util::now_seconds() + 600,
        limit: NonZeroU32::MIN,
    });
    for conflict in [false, true] {
        if conflict {
            repo.create_client(&client).await.unwrap();
            let mut store = repo.store.write().await;
            store.dcr_put(
                "expired".to_string(),
                super::super::DcrIatUseEntry {
                    expires_at: qid_core::util::now_seconds().saturating_sub(1),
                    registrations: 1,
                },
            );
        }
        let (reached, resume) = pause_next_write(&repo, true);
        let registration = repo.create_client_with_dcr_iat_use(&client, usage);
        tokio::pin!(registration);
        tokio::select! {
            outcome = &mut registration => panic!("registration did not persist: {outcome:?}"),
            reached = reached => {
                reached.unwrap();
                resume.send(()).unwrap();
            }
        }
        assert!(matches!(registration.await, Err(QidError::Internal { .. })));
        assert_eq!(
            repo.list_clients(&realm).await.unwrap().len(),
            usize::from(conflict)
        );
        let store = repo.store.read().await;
        assert_eq!(store.dcr_iat_uses.len(), usize::from(conflict));
        assert_eq!(store.dcr_iat_expiries.len(), usize::from(conflict));
        if conflict {
            let expired = store.dcr_iat_uses.get("expired").unwrap();
            assert_eq!(expired.registrations, 1);
            assert!(
                store
                    .dcr_iat_expiries
                    .contains(&(expired.expires_at, "expired".to_string()))
            );
        }
    }
}

#[tokio::test]
async fn metered_file_registration_reclaims_only_a_bounded_expired_batch() {
    use crate::DcrInitialAccessTokenUse;
    use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
    use std::num::NonZeroU32;

    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("store.json");
    let repo = FileRepository::new(file.to_str().unwrap()).await.unwrap();
    let now = qid_core::util::now_seconds();
    // Seed more than the opportunistic bound as already-expired counters while
    // the same repository stays open. Direct store access keeps the test free of
    // clock sleeps; the registration below must reclaim only the bounded batch.
    let bound = DcrInitialAccessTokenUse::OPPORTUNISTIC_CLEANUP_LIMIT as usize;
    let seeded = bound * 2 + 50;
    assert!(seeded > bound * 2);
    {
        let mut store = repo.store.write().await;
        for i in 0..seeded {
            let fingerprint = format!("expired-{i:04}");
            store.dcr_iat_uses.insert(
                fingerprint.clone(),
                super::super::DcrIatUseEntry {
                    expires_at: now - 10,
                    registrations: 1,
                },
            );
            store.dcr_iat_expiries.insert((now - 10, fingerprint));
        }
    }
    {
        let store = repo.store.read().await;
        assert_eq!(store.dcr_iat_uses.len(), seeded);
        assert_eq!(store.dcr_iat_expiries.len(), seeded);
    }
    let incumbent: Client = serde_json::from_value(serde_json::json!({
        "id": "incumbent-record", "realm_id": "realm", "client_id": "live-public", "client_type": "public",
        "redirect_uris": [], "grant_types": [],
    }))
    .unwrap();
    let client: Client = serde_json::from_value(serde_json::json!({
        "id": "live-record", "realm_id": "realm", "client_id": "fresh-public", "client_type": "public",
        "redirect_uris": [], "grant_types": [],
    }))
    .unwrap();
    let usage = Some(DcrInitialAccessTokenUse {
        fingerprint: [42; 32],
        expires_at: now + 600,
        limit: NonZeroU32::MIN,
    });
    repo.create_client(&incumbent).await.unwrap();
    // A first conflict persists a zero-count retention row and still performs
    // only one bounded cleanup batch under the open store lock.
    assert!(matches!(
        repo.create_client_with_dcr_iat_use(&incumbent, usage).await,
        Err(QidError::Conflict { .. })
    ));
    {
        let store = repo.store.read().await;
        assert!(store.clients.contains_key("incumbent-record"));
        assert_eq!(store.dcr_iat_uses.len(), seeded - bound + 1);
        assert_eq!(store.dcr_iat_expiries.len(), store.dcr_iat_uses.len());
        let live_key = URL_SAFE_NO_PAD.encode([42; 32]);
        let entry = store
            .dcr_iat_uses
            .get(&live_key)
            .expect("retention row remains");
        assert_eq!(entry.expires_at, now + 600);
        assert_eq!(entry.registrations, 0);
    }
    // A later success uses one registration and reclaims only the next bounded batch.
    repo.create_client_with_dcr_iat_use(&client, usage)
        .await
        .unwrap();
    {
        let store = repo.store.read().await;
        assert!(store.clients.contains_key("live-record"));
        assert_eq!(store.dcr_iat_uses.len(), seeded - bound * 2 + 1);
        assert_eq!(
            store.dcr_iat_expiries.len(),
            store.dcr_iat_uses.len(),
            "expiry index stays consistent with the rows"
        );
        let live_key = URL_SAFE_NO_PAD.encode([42; 32]);
        let entry = store
            .dcr_iat_uses
            .get(&live_key)
            .expect("live counter remains");
        assert_eq!(entry.expires_at, now + 600);
        assert_eq!(entry.registrations, 1);
    }
    // The surviving expired counters remain eligible for the scheduled idle cleanup.
    let leftover = seeded - bound * 2;
    assert_eq!(
        repo.cleanup_expired_dcr_iat_uses(now, 1000).await.unwrap(),
        leftover as u64
    );
    assert_eq!(
        repo.cleanup_expired_dcr_iat_uses(now, 1000).await.unwrap(),
        0
    );
    // The live counter expires at now+600, so a future cleanup reclaims it.
    assert_eq!(
        repo.cleanup_expired_dcr_iat_uses(now + 600 + 1, 1000)
            .await
            .unwrap(),
        1
    );
}

fn scim_batch_pair() -> (ScimUser, ScimGroup) {
    let user = ScimUser {
        id: "member".into(),
        realm_id: "corp".into(),
        external_id: None,
        user_name: "member".into(),
        name_json: serde_json::json!({}),
        emails_json: serde_json::json!([]),
        enterprise_json: serde_json::json!({}),
        custom_attributes: Default::default(),
        directory_provider_id: None,
        deprovisioned_at: None,
        active: true,
    };
    let group = ScimGroup {
        id: "team".into(),
        realm_id: user.realm_id.clone(),
        external_id: None,
        display_name: "team".into(),
        members_json: serde_json::json!([{"value": user.id, "type": "User"}]),
    };
    (user, group)
}

#[tokio::test]
async fn scim_batch_rolls_back_failed_save_even_if_caller_is_cancelled() {
    use crate::ScimCreate;

    let (file, repo) = TestFile::new().await;
    repo.migrate().await.unwrap();
    let before = tokio::fs::read(&file.0).await.unwrap();
    let (user, group) = scim_batch_pair();
    for cancelled in [false, true] {
        let (reached, resume) = pause_next_write(&repo, true);
        let task = tokio::spawn({
            let (repo, user, group) = (repo.clone(), user.clone(), group.clone());
            async move {
                repo.create_scim_batch(&[ScimCreate::User(&user), ScimCreate::Group(&group)])
                    .await
            }
        });
        complete(reached).await.unwrap();
        let mut reader = Box::pin(repo.get_scim_user(&user.id));
        assert_pending(reader.as_mut()).await;
        if cancelled {
            task.abort();
        }
        resume.send(()).unwrap();
        match complete(task).await {
            Err(error) if cancelled => assert!(error.is_cancelled()),
            result => assert!(result.unwrap().unwrap_err().index.is_none()),
        }
        assert!(complete(reader).await.unwrap().is_none());
        assert!(repo.get_scim_group(&group.id).await.unwrap().is_none());
        assert_eq!(tokio::fs::read(&file.0).await.unwrap(), before);
        assert!(
            !file
                .0
                .with_added_extension("stage")
                .join("current.tmp")
                .exists()
        );
    }

    repo.create_scim_batch(&[ScimCreate::User(&user), ScimCreate::Group(&group)])
        .await
        .unwrap();
    drop(repo);
    let reopened = file.reopen().await;
    assert!(reopened.get_scim_user(&user.id).await.unwrap().is_some());
    let stored = reopened.get_scim_group(&group.id).await.unwrap().unwrap();
    assert_eq!(stored.members_json, group.members_json);
}

#[tokio::test]
async fn scim_batch_restores_the_file_after_post_rename_failure() {
    use crate::ScimCreate;

    let (file, repo) = TestFile::new().await;
    repo.migrate().await.unwrap();
    let before = tokio::fs::read(&file.0).await.unwrap();
    let (user, group) = scim_batch_pair();
    let (reached, resume) = fail_after_rename(&repo);
    let task = tokio::spawn({
        let (repo, user, group) = (repo.clone(), user.clone(), group.clone());
        async move {
            repo.create_scim_batch(&[ScimCreate::User(&user), ScimCreate::Group(&group)])
                .await
        }
    });
    complete(reached).await.unwrap();
    assert_ne!(tokio::fs::read(&file.0).await.unwrap(), before);
    resume.send(()).unwrap();
    assert!(complete(task).await.unwrap().unwrap_err().index.is_none());
    assert_eq!(tokio::fs::read(&file.0).await.unwrap(), before);
    assert!(repo.get_scim_user(&user.id).await.unwrap().is_none());
    assert!(repo.get_scim_group(&group.id).await.unwrap().is_none());
    assert!(
        !file
            .0
            .with_added_extension("stage")
            .join("current.tmp")
            .exists()
    );
}

#[tokio::test]
async fn scim_batch_respects_interval_flush_mode() {
    use crate::ScimCreate;

    let (file, mut repo) = TestFile::new().await;
    repo.migrate().await.unwrap();
    repo.flush_mode = FileFlushMode::Interval(std::time::Duration::from_secs(3600));
    let before = tokio::fs::read(&file.0).await.unwrap();
    let (user, group) = scim_batch_pair();
    repo.create_scim_batch(&[ScimCreate::User(&user), ScimCreate::Group(&group)])
        .await
        .unwrap();
    assert!(repo.dirty.load(Ordering::Acquire));
    assert_eq!(tokio::fs::read(&file.0).await.unwrap(), before);
    assert!(repo.get_scim_user(&user.id).await.unwrap().is_some());
    repo.flush().await.unwrap();
    assert_ne!(tokio::fs::read(&file.0).await.unwrap(), before);
}

async fn fail_one_write<F>(repo: &FileRepository, operation: F) -> F::Output
where
    F: std::future::Future + Send + 'static,
    F::Output: Send + 'static,
{
    let (reached, resume) = pause_next_write(repo, true);
    let task = tokio::spawn(operation);
    complete(reached).await.unwrap();
    resume.send(()).unwrap();
    complete(task).await.unwrap()
}

#[tokio::test]
async fn grant_inserts_roll_back_failed_immediate_writes() {
    let (file, repo) = TestFile::new().await;
    repo.migrate().await.unwrap();

    let par = ParRequest {
        request_uri: "urn:qid:par:rollback".into(),
        client_id: "client".into(),
        client_registration_id: Some("client".into()),
        realm_id: "test".into(),
        params_json: serde_json::json!({}),
        expires_at: 200,
        used: false,
        created_at: 100,
    };
    let before = tokio::fs::read(&file.0).await.unwrap();
    let outcome = fail_one_write(&repo, {
        let repo = repo.clone();
        let par = par.clone();
        async move { repo.store_par_request(&par).await }
    })
    .await;
    assert!(matches!(outcome, Err(QidError::Internal { .. })));
    assert!(
        repo.get_par_request(&par.request_uri)
            .await
            .unwrap()
            .is_none()
    );
    assert_eq!(tokio::fs::read(&file.0).await.unwrap(), before);
    repo.store_par_request(&par).await.unwrap();

    let device = DeviceAuthorizationGrant {
        device_code_hash: "rollback-device".into(),
        user_code: "ROLL-BACK".into(),
        client_id: "client".into(),
        client_registration_id: Some("client".into()),
        realm_id: "test".into(),
        scopes: vec![],
        resource: vec![],
        audience: vec![],
        user_id: None,
        expires_at: 200,
        approved_at: None,
        denied_at: None,
        consumed: false,
        last_poll_at: None,
        poll_interval_seconds: 5,
        created_at: 100,
    };
    let before = tokio::fs::read(&file.0).await.unwrap();
    let outcome = fail_one_write(&repo, {
        let repo = repo.clone();
        let device = device.clone();
        async move { repo.store_device_authorization_grant(&device).await }
    })
    .await;
    assert!(matches!(outcome, Err(QidError::Internal { .. })));
    assert!(
        repo.get_device_authorization_grant(&device.device_code_hash)
            .await
            .unwrap()
            .is_none()
    );
    assert_eq!(tokio::fs::read(&file.0).await.unwrap(), before);
    repo.store_device_authorization_grant(&device)
        .await
        .unwrap();

    let backchannel = BackchannelAuthenticationGrant {
        auth_req_id_hash: "rollback-backchannel".into(),
        client_id: "client".into(),
        client_registration_id: Some("client".into()),
        realm_id: "test".into(),
        login_hint: "user".into(),
        binding_message: None,
        scopes: vec![],
        resource: vec![],
        audience: vec![],
        user_id: Some("user".into()),
        expires_at: 200,
        approved_at: None,
        denied_at: None,
        consumed: false,
        last_poll_at: None,
        poll_interval_seconds: 5,
        client_notification_token: None,
        created_at: 100,
    };
    let before = tokio::fs::read(&file.0).await.unwrap();
    let outcome = fail_one_write(&repo, {
        let repo = repo.clone();
        let backchannel = backchannel.clone();
        async move {
            repo.store_backchannel_authentication_grant(&backchannel)
                .await
        }
    })
    .await;
    assert!(matches!(outcome, Err(QidError::Internal { .. })));
    assert!(
        repo.get_backchannel_authentication_grant(&backchannel.auth_req_id_hash)
            .await
            .unwrap()
            .is_none()
    );
    assert_eq!(tokio::fs::read(&file.0).await.unwrap(), before);
    repo.store_backchannel_authentication_grant(&backchannel)
        .await
        .unwrap();
}

#[tokio::test]
async fn create_only_inserts_roll_back_failed_immediate_writes() {
    let (file, repo) = TestFile::new().await;
    repo.migrate().await.unwrap();
    let realm = RealmId::from("test");

    let client = qid_core::test_helpers::sample_cross_realm_client(
        "rollback-client-record",
        "test",
        "rollback-client",
    );
    let before = tokio::fs::read(&file.0).await.unwrap();
    let outcome = fail_one_write(&repo, {
        let repo = repo.clone();
        let client = client.clone();
        async move { repo.create_client(&client).await }
    })
    .await;
    assert!(matches!(outcome, Err(QidError::Internal { .. })));
    assert!(
        repo.get_client_by_client_id(&realm, &client.client_id)
            .await
            .unwrap()
            .is_none()
    );
    assert_eq!(tokio::fs::read(&file.0).await.unwrap(), before);
    repo.create_client(&client).await.unwrap();

    let bundle = PolicyBundle {
        id: "rollback-policy".into(),
        realm_id: "test".into(),
        name: "rollback".into(),
        source_hash: "hash".into(),
        compiled_json: serde_json::json!({}),
        version: 1,
        active: true,
    };
    let before = tokio::fs::read(&file.0).await.unwrap();
    let outcome = fail_one_write(&repo, {
        let repo = repo.clone();
        let bundle = bundle.clone();
        async move { repo.create_policy_bundle(&bundle).await }
    })
    .await;
    assert!(matches!(outcome, Err(QidError::Internal { .. })));
    assert!(repo.list_policy_bundles(&realm).await.unwrap().is_empty());
    assert_eq!(tokio::fs::read(&file.0).await.unwrap(), before);
    repo.create_policy_bundle(&bundle).await.unwrap();

    let (user, group) = scim_batch_pair();
    let before = tokio::fs::read(&file.0).await.unwrap();
    let outcome = fail_one_write(&repo, {
        let repo = repo.clone();
        let user = user.clone();
        async move { repo.create_scim_user(&user).await }
    })
    .await;
    assert!(matches!(outcome, Err(QidError::Internal { .. })));
    assert!(repo.get_scim_user(&user.id).await.unwrap().is_none());
    assert_eq!(tokio::fs::read(&file.0).await.unwrap(), before);
    repo.create_scim_user(&user).await.unwrap();

    let before = tokio::fs::read(&file.0).await.unwrap();
    let outcome = fail_one_write(&repo, {
        let repo = repo.clone();
        let group = group.clone();
        async move { repo.create_scim_group(&group).await }
    })
    .await;
    assert!(matches!(outcome, Err(QidError::Internal { .. })));
    assert!(repo.get_scim_group(&group.id).await.unwrap().is_none());
    assert_eq!(tokio::fs::read(&file.0).await.unwrap(), before);
    repo.create_scim_group(&group).await.unwrap();
}

#[tokio::test]
async fn grant_insert_restores_the_file_after_post_rename_failure() {
    let (file, repo) = TestFile::new().await;
    repo.migrate().await.unwrap();
    let before = tokio::fs::read(&file.0).await.unwrap();
    let par = ParRequest {
        request_uri: "urn:qid:par:post-rename".into(),
        client_id: "client".into(),
        client_registration_id: Some("client".into()),
        realm_id: "test".into(),
        params_json: serde_json::json!({}),
        expires_at: 200,
        used: false,
        created_at: 100,
    };
    let (reached, resume) = fail_after_rename(&repo);
    let task = tokio::spawn({
        let repo = repo.clone();
        let par = par.clone();
        async move { repo.store_par_request(&par).await }
    });
    complete(reached).await.unwrap();
    assert_ne!(tokio::fs::read(&file.0).await.unwrap(), before);
    resume.send(()).unwrap();
    assert!(matches!(
        complete(task).await.unwrap(),
        Err(QidError::Internal { .. })
    ));
    assert!(
        repo.get_par_request(&par.request_uri)
            .await
            .unwrap()
            .is_none()
    );
    assert_eq!(tokio::fs::read(&file.0).await.unwrap(), before);
    repo.store_par_request(&par).await.unwrap();
}

#[tokio::test]
async fn device_registration_rolls_back_failed_immediate_write() {
    let (file, repo) = TestFile::new().await;
    repo.migrate().await.unwrap();
    let before = tokio::fs::read(&file.0).await.unwrap();
    let device = Device {
        id: "rollback-device-record".into(),
        user_id: "user".into(),
        realm_id: "test".into(),
        device_name: None,
        device_type: "browser".into(),
        posture: vec![],
        registered_at: 100,
        last_seen_at: 100,
    };
    let outcome = fail_one_write(&repo, {
        let repo = repo.clone();
        let device = device.clone();
        async move { repo.register_device(&device).await }
    })
    .await;
    assert!(matches!(outcome, Err(QidError::Internal { .. })));
    assert!(repo.get_device(&device.id).await.unwrap().is_none());
    assert_eq!(tokio::fs::read(&file.0).await.unwrap(), before);
    repo.register_device(&device).await.unwrap();
    assert!(repo.get_device(&device.id).await.unwrap().is_some());
}

#[tokio::test]
async fn map_write_delete_rolls_back_failed_immediate_write() {
    let (file, repo) = TestFile::new().await;
    repo.migrate().await.unwrap();
    let realm = RealmId::from("test");
    let bundle = PolicyBundle {
        id: "rollback-policy-delete".into(),
        realm_id: "test".into(),
        name: "rollback".into(),
        source_hash: "hash".into(),
        compiled_json: serde_json::json!({}),
        version: 1,
        active: true,
    };
    repo.create_policy_bundle(&bundle).await.unwrap();
    let before = tokio::fs::read(&file.0).await.unwrap();
    let outcome = fail_one_write(&repo, {
        let repo = repo.clone();
        async move { repo.delete_policy_bundle("rollback-policy-delete").await }
    })
    .await;
    assert!(matches!(outcome, Err(QidError::Internal { .. })));
    assert_eq!(repo.list_policy_bundles(&realm).await.unwrap().len(), 1);
    assert_eq!(tokio::fs::read(&file.0).await.unwrap(), before);
    repo.delete_policy_bundle("rollback-policy-delete")
        .await
        .unwrap();
    assert!(repo.list_policy_bundles(&realm).await.unwrap().is_empty());
}
