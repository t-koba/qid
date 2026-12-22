use super::*;

#[tokio::test]
async fn postgres_federated_provisioning_rolls_back_final_audit_then_retries() {
    let url = match std::env::var("QID_TEST_POSTGRES_URL") {
        Ok(url) => url,
        Err(std::env::VarError::NotPresent) => {
            eprintln!(
                "skipping PostgreSQL JIT provisioning evidence: QID_TEST_POSTGRES_URL is unset"
            );
            return;
        }
        Err(_) => panic!("QID_TEST_POSTGRES_URL must be valid Unicode"),
    };
    assert!(url.starts_with("postgres://") || url.starts_with("postgresql://"));
    let repo = SqlRepository::connect(&url).await.unwrap();
    repo.migrate().await.unwrap();
    let pool = PgPool::connect(&url).await.unwrap();
    let suffix = ulid::Ulid::new();
    let realm = format!("jit-{suffix}").into();
    let tenant = format!("tenant-{suffix}").into();
    repo.create_realm(
        &tenant,
        &realm,
        &format!("https://id.example.com/jit/{suffix}"),
        None,
    )
    .await
    .unwrap();

    let user = User {
        id: format!("user-{suffix}"),
        realm_id: realm.as_str().to_owned(),
        email: Some(format!("jit-{suffix}@example.com")),
        email_verified: false,
        display_name: None,
        failed_login_attempts: 0,
        locked_until: None,
        org: None,
    };
    let link = CiamIdentityLink {
        id: format!("link-{suffix}"),
        realm_id: user.realm_id.clone(),
        user_id: user.id.clone(),
        provider: format!("https://upstream.example.com/{suffix}"),
        external_subject: format!("external-{suffix}"),
        external_email: user.email.clone(),
        profile_json: serde_json::json!({}),
        linked_at_epoch_seconds: 102,
        verified: true,
    };
    let audit = |kind, action: &str, created_at| AuditEvent {
        id: format!("jit-{kind}-{suffix}"),
        realm_id: Some(user.realm_id.clone()),
        actor: "federation-broker".into(),
        action: action.into(),
        target_type: "ciam_identity".into(),
        target_id: user.id.clone(),
        reason: "PostgreSQL provisioning test".into(),
        metadata_json: serde_json::json!({}),
        created_at,
        previous_hash: None,
        event_hash: None,
    };
    let prior = audit("prior", "test.prior_event", 100).with_chain_hashes(None);
    repo.append_audit_event(&prior).await.unwrap();
    let account_audit = audit("account", "federation.jit_account_created", 101);
    let link_audit = audit("link", "federation.ciam_identity_link_stored", 102);
    let duplicate = AuditEvent {
        id: prior.id.clone(),
        ..link_audit.clone()
    };
    let provision = async |event: &AuditEvent| {
        tokio::time::timeout(
            Duration::from_secs(10),
            repo.provision_federated_identity(&user, &link, &account_audit, event),
        )
        .await
        .expect("federated provisioning must complete without waiting on locks")
    };
    // A conflict naming this ID can only come from the final audit append.
    let error = provision(&duplicate).await.unwrap_err();
    assert!(
        matches!(&error, QidError::Conflict { message } if message.contains(&prior.id)),
        "expected duplicate final audit ID, got {error}"
    );

    // Read committed rows through a separate PostgreSQL pool. Include unverified
    // links too so a partial write cannot hide from the rollback assertion.
    let users = || {
        sqlx::query_as::<_, (String, Option<String>, bool)>(
            "SELECT id, email, email_verified <> 0 FROM users WHERE realm_id = $1 LIMIT 2",
        )
        .bind(realm.as_str())
        .fetch_all(&pool)
    };
    let links = || {
        sqlx::query_as::<_, (String, String, String, String, bool)>(
            "SELECT id, user_id, provider, external_subject, verified <> 0 FROM ciam_identity_links WHERE realm_id = $1 LIMIT 2",
        )
        .bind(realm.as_str())
        .fetch_all(&pool)
    };
    assert!(users().await.unwrap().is_empty());
    assert!(links().await.unwrap().is_empty());
    let events = repo.list_audit_events(Some(&realm), 4).await.unwrap();
    let [original] = events.as_slice() else {
        panic!("only the pre-existing audit should survive rollback: {events:?}");
    };
    assert_eq!(original.id, prior.id);
    assert_eq!(original.action, prior.action);
    assert_eq!(original.event_hash, prior.event_hash);
    let chain = repo.verify_audit_chain(Some(&realm)).await.unwrap();
    assert!(chain.valid, "{chain:?}");

    provision(&link_audit).await.unwrap();
    assert_eq!(
        users().await.unwrap(),
        [(user.id.clone(), user.email, false)]
    );
    assert_eq!(
        links().await.unwrap(),
        [(link.id, user.id, link.provider, link.external_subject, true)]
    );
    let events = repo.list_audit_events(Some(&realm), 4).await.unwrap();
    let [stored, created, original] = events.as_slice() else {
        panic!("expected the original audit and both success audits: {events:?}");
    };
    for (event, expected) in [
        (original, &prior),
        (created, &account_audit),
        (stored, &link_audit),
    ] {
        assert_eq!(event.id, expected.id);
        assert_eq!(event.action, expected.action);
    }
    assert_eq!(original.event_hash, prior.event_hash);
    assert_eq!(created.previous_hash, original.event_hash);
    assert_eq!(stored.previous_hash, created.event_hash);
    let chain = repo.verify_audit_chain(Some(&realm)).await.unwrap();
    assert!(chain.valid, "{chain:?}");
    assert_eq!(chain.checked_events, 3);

    repo.delete_realm(&realm, &tenant).await.unwrap();
    // Realm deletion preserves audit history; remove only this fixture's stream.
    for (statement, key) in [
        (
            "DELETE FROM audit_events WHERE realm_id = $1",
            realm.as_str().to_owned(),
        ),
        (
            "DELETE FROM audit_chain_locks WHERE stream_id = $1",
            format!("realm:{}", realm.as_str()),
        ),
    ] {
        sqlx::query(statement)
            .bind(key)
            .execute(&pool)
            .await
            .unwrap();
    }
    pool.close().await;
    repo.close().await;
}
