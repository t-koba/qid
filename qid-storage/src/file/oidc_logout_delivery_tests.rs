use super::super::persistence_tests::{TestFile, fail_after_rename, pause_next_write};
use super::*;
use std::time::Duration;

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
async fn atomic_logout_survives_interval_flush_and_reopen_and_leases_are_fenced() {
    let (file, initial) = TestFile::new().await;
    drop(initial);
    let repo = FileRepository::new_with_flush_mode(
        file.0.to_str().unwrap(),
        FileFlushMode::Interval(Duration::from_secs(3_600)),
    )
    .await
    .unwrap();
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
    repo.close().await.unwrap();

    let repo = file.reopen().await;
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

    let expiring = delivery("delivery-2", "session-2", "registration-2", 105);
    repo.create_session(&session("session-2", "realm-1"))
        .await
        .unwrap();
    assert!(
        repo.revoke_session_and_enqueue_oidc_logout_deliveries(
            "session-2",
            "realm-1",
            std::slice::from_ref(&expiring),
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
    repo.close().await.unwrap();
}

#[tokio::test]
async fn realm_capacity_rejects_without_revoking_and_recovers_after_delivery() {
    let (_file, repo) = TestFile::new().await;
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
}

#[tokio::test]
async fn failed_outbox_persistence_does_not_revoke_the_session() {
    let (file, repo) = TestFile::new().await;
    repo.create_session(&session("session-1", "realm-1"))
        .await
        .unwrap();
    let record = delivery("delivery-1", "session-1", "registration-1", 200);
    let (entered, resume) = pause_next_write(&repo, true);
    let operation = tokio::spawn({
        let repo = repo.clone();
        async move {
            repo.revoke_session_and_enqueue_oidc_logout_deliveries(
                "session-1",
                "realm-1",
                &[record],
                4096,
            )
            .await
        }
    });
    entered.await.unwrap();
    resume.send(()).unwrap();
    assert!(operation.await.unwrap().is_err());
    assert!(
        !repo
            .get_session("session-1")
            .await
            .unwrap()
            .unwrap()
            .revoked
    );
    drop(repo);

    let reopened = file.reopen().await;
    assert!(
        !reopened
            .get_session("session-1")
            .await
            .unwrap()
            .unwrap()
            .revoked
    );
    assert!(
        reopened
            .claim_oidc_logout_deliveries(100, 110, 1)
            .await
            .unwrap()
            .is_empty()
    );
}

#[tokio::test]
async fn a_post_rename_storage_error_keeps_the_live_view_aligned_with_disk() {
    let (_file, repo) = TestFile::new().await;
    repo.create_session(&session("session-1", "realm-1"))
        .await
        .unwrap();
    let record = delivery("delivery-1", "session-1", "registration-1", 200);
    let (entered, resume) = fail_after_rename(&repo);
    let operation = tokio::spawn({
        let repo = repo.clone();
        async move {
            repo.revoke_session_and_enqueue_oidc_logout_deliveries(
                "session-1",
                "realm-1",
                &[record],
                4096,
            )
            .await
        }
    });
    entered.await.unwrap();
    resume.send(()).unwrap();
    assert!(operation.await.unwrap().is_err());
    assert!(
        repo.get_session("session-1")
            .await
            .unwrap()
            .unwrap()
            .revoked
    );
    assert_eq!(
        repo.claim_oidc_logout_deliveries(100, 110, 1)
            .await
            .unwrap()
            .len(),
        1
    );
}
