use super::super::iga_tests::test_support::IsolatedDb;
use super::*;

fn session(id: &str, realm_id: &str) -> Session {
    Session {
        id: id.into(),
        realm_id: realm_id.into(),
        user_id: "user-1".into(),
        auth_time: 10,
        acr: None,
        amr: Vec::new(),
        idle_expires_at: 1_000,
        absolute_expires_at: 1_000,
        revoked: false,
        created_at: 10,
        cnf: None,
    }
}

async fn create_owner(repo: &SqlRepository) {
    let realm = RealmId::from("realm-1");
    repo.create_realm(
        &TenantId("tenant-1".into()),
        &realm,
        "https://issuer.example",
        None,
    )
    .await
    .unwrap();
    repo.create_user(&User {
        id: "user-1".into(),
        realm_id: "realm-1".into(),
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

fn delivery(
    id: &str,
    session_id: &str,
    registration_id: &str,
    expires_at: u64,
) -> OidcLogoutDeliveryRecord {
    OidcLogoutDeliveryRecord {
        id: id.into(),
        realm_id: "realm-1".into(),
        session_id: session_id.into(),
        client_registration_id: registration_id.into(),
        client_id: format!("client-{registration_id}"),
        callback_uri: format!("https://{registration_id}.example/logout"),
        issuer: "https://issuer.example".into(),
        subject: Some("subject-1".into()),
        sid: session_id.into(),
        jti: format!("jti-{id}"),
        issued_at: 100,
        expires_at,
        available_at: 100,
        attempts: 0,
        lease_until: None,
        lease_token: None,
    }
}

#[tokio::test]
async fn session_revocation_and_outbox_rows_commit_once_and_retry_leases_are_fenced() {
    let db = IsolatedDb::setup().await;
    let repo = db.repo();
    create_owner(repo).await;
    repo.create_session(&session("session-1", "realm-1"))
        .await
        .unwrap();
    let record = delivery("delivery-1", "session-1", "registration-1", 200);
    let (left, right) = tokio::join!(
        repo.revoke_session_and_enqueue_oidc_logout_deliveries(
            "session-1",
            "realm-1",
            std::slice::from_ref(&record),
            4096,
        ),
        repo.revoke_session_and_enqueue_oidc_logout_deliveries(
            "session-1",
            "realm-1",
            std::slice::from_ref(&record),
            4096,
        ),
    );
    let winners = [left.unwrap(), right.unwrap()]
        .into_iter()
        .filter(Option::is_some)
        .count();
    assert_eq!(winners, 1);
    assert!(
        repo.get_session("session-1")
            .await
            .unwrap()
            .unwrap()
            .revoked
    );

    let first = repo
        .claim_oidc_logout_deliveries(100, 110, 1)
        .await
        .unwrap();
    assert_eq!(first.len(), 1);
    let old_lease = first[0].lease_token.clone().unwrap();
    assert!(
        repo.claim_oidc_logout_deliveries(105, 115, 1)
            .await
            .unwrap()
            .is_empty()
    );
    let second = repo
        .claim_oidc_logout_deliveries(110, 120, 1)
        .await
        .unwrap();
    assert_eq!(second.len(), 1);
    let current_lease = second[0].lease_token.clone().unwrap();
    assert_ne!(old_lease, current_lease);
    assert!(
        !repo
            .delete_oidc_logout_delivery("delivery-1", &old_lease)
            .await
            .unwrap()
    );
    assert!(
        repo.retry_oidc_logout_delivery("delivery-1", &current_lease, 120)
            .await
            .unwrap()
    );
    let retried = repo
        .claim_oidc_logout_deliveries(120, 130, 1)
        .await
        .unwrap();
    assert_eq!(retried[0].attempts, 1);
    assert!(
        repo.delete_oidc_logout_delivery("delivery-1", retried[0].lease_token.as_deref().unwrap())
            .await
            .unwrap()
    );

    let expired = delivery("delivery-expired", "session-2", "registration-2", 105);
    repo.create_session(&session("session-2", "realm-1"))
        .await
        .unwrap();
    assert!(
        repo.revoke_session_and_enqueue_oidc_logout_deliveries(
            "session-2",
            "realm-1",
            std::slice::from_ref(&expired),
            4096,
        )
        .await
        .unwrap()
        .is_some()
    );
    assert_eq!(
        repo.cleanup_expired_oidc_logout_deliveries(105, 1)
            .await
            .unwrap(),
        1
    );
    assert!(
        repo.claim_oidc_logout_deliveries(105, 115, 1)
            .await
            .unwrap()
            .is_empty()
    );
    db.cleanup().await;
}

#[tokio::test]
async fn realm_capacity_rejects_without_revoking_and_recovers_after_delivery() {
    let db = IsolatedDb::setup().await;
    let repo = db.repo();
    create_owner(repo).await;
    repo.create_session(&session("session-1", "realm-1"))
        .await
        .unwrap();
    repo.create_session(&session("session-2", "realm-1"))
        .await
        .unwrap();
    let first = delivery("delivery-1", "session-1", "registration-1", 200);
    let second = delivery("delivery-2", "session-2", "registration-2", 200);
    assert!(repo
        .revoke_session_and_enqueue_oidc_logout_deliveries(
            "session-1", "realm-1", &[first], 1,
        )
        .await
        .unwrap()
        .is_some());
    assert!(
        repo.revoke_session_and_enqueue_oidc_logout_deliveries(
            "session-2",
            "realm-1",
            std::slice::from_ref(&second),
            1,
        )
        .await
        .is_err()
    );
    assert!(
        !repo
            .get_session("session-2")
            .await
            .unwrap()
            .unwrap()
            .revoked
    );

    let claimed = repo
        .claim_oidc_logout_deliveries(100, 110, 1)
        .await
        .unwrap();
    assert_eq!(claimed.len(), 1);
    assert!(
        repo.delete_oidc_logout_delivery("delivery-1", claimed[0].lease_token.as_deref().unwrap())
            .await
            .unwrap()
    );
    assert!(
        repo.revoke_session_and_enqueue_oidc_logout_deliveries(
            "session-2",
            "realm-1",
            &[second],
            1,
        )
        .await
        .unwrap()
        .is_some()
    );
    db.cleanup().await;
}

#[tokio::test]
async fn failed_delivery_insert_rolls_back_session_revocation() {
    let db = IsolatedDb::setup().await;
    let repo = db.repo();
    create_owner(repo).await;
    repo.create_session(&session("session-1", "realm-1"))
        .await
        .unwrap();
    sqlx::query("CREATE TRIGGER fail_oidc_logout_delivery BEFORE INSERT ON oidc_backchannel_logout_deliveries BEGIN SELECT RAISE(ABORT, 'injected outbox insert failure'); END")
        .execute(&repo.pool)
        .await
        .unwrap();
    let record = delivery("delivery-1", "session-1", "registration-1", 200);
    let error = repo
        .revoke_session_and_enqueue_oidc_logout_deliveries(
            "session-1",
            "realm-1",
            std::slice::from_ref(&record),
            4096,
        )
        .await
        .unwrap_err();
    assert!(error.to_string().contains("injected outbox insert failure"));
    assert!(
        !repo
            .get_session("session-1")
            .await
            .unwrap()
            .unwrap()
            .revoked
    );
    let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM oidc_backchannel_logout_deliveries")
        .fetch_one(&repo.pool)
        .await
        .unwrap();
    assert_eq!(count, 0);

    sqlx::query("DROP TRIGGER fail_oidc_logout_delivery")
        .execute(&repo.pool)
        .await
        .unwrap();
    assert!(
        repo.revoke_session_and_enqueue_oidc_logout_deliveries(
            "session-1",
            "realm-1",
            std::slice::from_ref(&record),
            4096,
        )
        .await
        .unwrap()
        .is_some()
    );
    db.cleanup().await;
}

#[tokio::test]
async fn foreign_session_cannot_enqueue_outbound_logout() {
    let db = IsolatedDb::setup().await;
    let repo = db.repo();
    create_owner(repo).await;
    repo.create_session(&session("session-1", "realm-1"))
        .await
        .unwrap();
    assert!(
        repo.revoke_session_and_enqueue_oidc_logout_deliveries(
            "session-1",
            "realm-other",
            &[],
            4096
        )
        .await
        .unwrap()
        .is_none()
    );
    assert!(
        !repo
            .get_session("session-1")
            .await
            .unwrap()
            .unwrap()
            .revoked
    );
    assert!(
        repo.claim_oidc_logout_deliveries(100, 110, 1)
            .await
            .unwrap()
            .is_empty()
    );
    db.cleanup().await;
}
