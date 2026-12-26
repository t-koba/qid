use super::*;

#[tokio::test]
async fn concurrent_session_creation_detected() {
    let (_state, repo) = setup_state().await;
    let now = util::now_seconds();
    let session = qid_core::models::Session {
        id: "concurrent-session-id".to_string(),
        realm_id: "test".to_string(),
        user_id: "user-id".to_string(),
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

    let r1 = repo.create_session(&session);
    let r2 = repo.create_session(&session);
    let (r1, r2) = tokio::join!(r1, r2);

    assert!(
        r1.is_err() || r2.is_err(),
        "duplicate session creation must be rejected"
    );
}
