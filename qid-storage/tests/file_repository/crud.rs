use super::*;

#[tokio::test]
async fn file_session_crud() {
    let repo = setup().await;
    let now = qid_core::util::now_seconds();
    let session = Session {
        id: "session-1".to_string(),
        realm_id: "test".to_string(),
        user_id: "user-1".to_string(),
        auth_time: now,
        acr: None,
        amr: Vec::new(),
        absolute_expires_at: now + 3600,
        idle_expires_at: now + 900,
        revoked: false,
        created_at: now,
        cnf: None,
    };
    repo.create_session(&session).await.unwrap();
    let loaded = repo.get_session("session-1").await.unwrap().unwrap();
    assert_eq!(loaded.user_id, "user-1");
    assert!(!loaded.revoked);
    repo.revoke_session("session-1", None).await.unwrap();
    let after_revoke = repo.get_session("session-1").await.unwrap().unwrap();
    assert!(after_revoke.revoked);
}

#[tokio::test]
async fn file_authorization_code_single_use() {
    let repo = setup().await;
    let now = qid_core::util::now_seconds();
    let code = AuthorizationCode {
        client_registration_id: Some("client-1".to_string()),
        id_token_verified_claims: None,
        userinfo_verified_claims: None,
        code_hash: "code-hash-1".to_string(),
        client_id: "client-1".to_string(),
        user_id: "user-1".to_string(),
        realm_id: "test".to_string(),
        redirect_uri: "https://example.com/cb".to_string(),
        state: None,
        nonce: None,
        auth_time: None,
        acr: None,
        amr: Vec::new(),
        code_challenge: None,
        code_challenge_method: None,
        scopes: vec!["openid".to_string()],
        resource: Vec::new(),
        authorization_details: None,
        expires_at: now + 3600,
        used: false,
        created_at: now,
        session_id: None,
        dpop_jkt: None,
    };
    repo.create_client(&sample_client("client-1", "test", "client-1"))
        .await
        .unwrap();
    repo.create_authorization_code(&code).await.unwrap();
    let loaded = repo
        .get_authorization_code("code-hash-1")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(loaded.client_id, "client-1");
    repo.mark_authorization_code_used(&code).await.unwrap();
    let second_use = repo.mark_authorization_code_used(&code).await;
    assert!(second_use.is_err(), "second use must be rejected");
}

#[tokio::test]
async fn file_token_family_reuse_detected() {
    let repo = setup().await;
    let now = qid_core::util::now_seconds();
    let family = test_family("tf-1", "hash-v1", now, Some(now + 86_400));
    repo.create_client(&sample_client("client-1", "test", "client-1"))
        .await
        .unwrap();
    repo.create_token_family(&family).await.unwrap();
    let fetched = repo.get_token_family("tf-1").await.unwrap().unwrap();
    assert_eq!(fetched.refresh_expires_at, family.refresh_expires_at);
    // Same hash presented twice must be detected
    let result = repo
        .update_token_family_refresh_hash("tf-1", "test", "hash-v1", "hash-v1", 7200)
        .await;
    assert!(
        result.is_err(),
        "same hash reuse must be rejected as replay"
    );
}

#[tokio::test]
async fn file_audit_chain_hash_integrity() {
    let repo = setup().await;
    let now = qid_core::util::now_seconds();

    let event1 = AuditEvent {
        id: "evt-1".to_string(),
        realm_id: Some("test".to_string()),
        actor: "admin".to_string(),
        action: "user.create".to_string(),
        target_type: "User".to_string(),
        target_id: "user-1".to_string(),
        reason: "test".to_string(),
        metadata_json: serde_json::json!({}),
        created_at: now,
        previous_hash: None,
        event_hash: None,
    }
    .with_chain_hashes(None);
    let event1_hash = event1.event_hash.clone();
    repo.append_audit_event(&event1).await.unwrap();

    let event2 = AuditEvent {
        id: "evt-2".to_string(),
        realm_id: Some("test".to_string()),
        actor: "admin".to_string(),
        action: "user.delete".to_string(),
        target_type: "User".to_string(),
        target_id: "user-1".to_string(),
        reason: "cleanup".to_string(),
        metadata_json: serde_json::json!({}),
        created_at: now + 1,
        previous_hash: event1_hash,
        event_hash: None,
    }
    .with_chain_hashes(event1.event_hash);
    repo.append_audit_event(&event2).await.unwrap();

    // Verify chain integrity via the repository's verification method
    let realm_verification = repo.verify_audit_chain(Some(&"test".into())).await.unwrap();
    assert!(realm_verification.valid, "audit chain must be valid");
    assert_eq!(
        realm_verification.checked_events, 2,
        "must verify both events"
    );
    assert_eq!(
        realm_verification.last_event_id,
        Some("evt-2".to_string()),
        "last event id must be the most recent"
    );
}

#[tokio::test]
async fn file_refresh_rotation_single_winner() {
    let repo = setup().await;
    let now = qid_core::util::now_seconds();
    let family = test_family("tf-race", "hash-v0", now, None);
    repo.create_client(&sample_client("client-1", "test", "client-1"))
        .await
        .unwrap();
    repo.create_token_family(&family).await.unwrap();
    // Both requests read "hash-v0" before either update (barrier after read).
    let r1 = repo.update_token_family_refresh_hash("tf-race", "test", "hash-v0", "hash-v1", 7000);
    let r2 = repo.update_token_family_refresh_hash("tf-race", "test", "hash-v0", "hash-v2", 7000);
    let (r1, r2) = tokio::join!(r1, r2);
    assert!(
        r1.is_ok() ^ r2.is_ok(),
        "exactly one overlapping rotation must win, got {r1:?} / {r2:?}"
    );
    let current = repo
        .get_token_family("tf-race")
        .await
        .unwrap()
        .unwrap()
        .current_refresh_hash;
    assert!(
        current == "hash-v1" || current == "hash-v2",
        "winner hash must be stored, got {current}"
    );
    let stored = repo.get_token_family("tf-race").await.unwrap().unwrap();
    assert_eq!(
        stored.refresh_expires_at,
        Some(7000),
        "rotation must pin the deadline"
    );
    // Stale expected hash must not rotate again.
    let stale = repo
        .update_token_family_refresh_hash("tf-race", "test", "hash-v0", "hash-v3", 7000)
        .await;
    assert!(stale.is_err(), "stale expected hash must be rejected");
}

#[tokio::test]
async fn file_refresh_rotation_revoked_stays_revoked() {
    let repo = setup().await;
    let now = qid_core::util::now_seconds();
    let family = test_family("tf-revoked", "hash-v0", now, None);
    repo.create_client(&sample_client("client-1", "test", "client-1"))
        .await
        .unwrap();
    repo.create_token_family(&family).await.unwrap();
    repo.revoke_token_family("tf-revoked", &family.realm_id)
        .await
        .unwrap();
    let result = repo
        .update_token_family_refresh_hash("tf-revoked", "test", "hash-v0", "hash-v1", 7000)
        .await;
    assert!(
        result.is_err(),
        "no successful consumption after revocation"
    );
}
