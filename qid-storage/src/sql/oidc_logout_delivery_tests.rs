use super::super::iga_tests::test_support::IsolatedDb;
use super::*;
use crate::oidc_logout_contract::{
    exercise_concurrent_admission_and_logout, exercise_concurrent_revocation_is_single_winner,
    exercise_lease_fencing_and_expiry, exercise_realm_capacity, exercise_stale_family_retry,
};
use crate::test_support::{delivery, session};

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

#[tokio::test]
async fn session_revocation_and_outbox_rows_commit_once_and_retry_leases_are_fenced() {
    let db = IsolatedDb::setup().await;
    let repo = db.repo();
    create_owner(repo).await;
    repo.create_session(&session("session-1", "realm-1"))
        .await
        .unwrap();
    exercise_concurrent_revocation_is_single_winner(repo).await;
    exercise_lease_fencing_and_expiry(repo).await;
    db.cleanup().await;
}

#[tokio::test]
async fn logout_retries_a_stale_family_snapshot_and_fences_later_issuance() {
    let db = IsolatedDb::setup().await;
    let repo = db.repo();
    exercise_stale_family_retry(repo).await;
    db.cleanup().await;
}

#[tokio::test]
async fn concurrent_family_admission_and_logout_have_one_serialized_winner() {
    let db = IsolatedDb::setup().await;
    let repo = db.repo();
    exercise_concurrent_admission_and_logout(repo).await;
    db.cleanup().await;
}

#[tokio::test]
async fn realm_capacity_commits_local_revocation_without_admitting_batch_and_recovers_after_delivery()
 {
    let db = IsolatedDb::setup().await;
    let repo = db.repo();
    exercise_realm_capacity(repo).await;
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
            Some(&[]),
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
            Some(&[]),
            std::slice::from_ref(&record),
            4096,
        )
        .await
        .unwrap()
        .is_revoked()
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
            Some(&[]),
            &[],
            4096
        )
        .await
        .unwrap()
        .is_session_unavailable()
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
