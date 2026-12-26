use super::super::persistence_tests::{TestFile, fail_after_rename, pause_next_write};
use super::*;
use crate::oidc_logout_contract::{
    exercise_concurrent_admission_and_logout, exercise_concurrent_revocation_is_single_winner,
    exercise_lease_fencing_and_expiry, exercise_realm_capacity, exercise_stale_family_retry,
};
use crate::test_support::{delivery, session};
use std::time::Duration;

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
    exercise_concurrent_revocation_is_single_winner(&repo).await;
    repo.close().await.unwrap();

    let repo = file.reopen().await;
    exercise_lease_fencing_and_expiry(&repo).await;
    repo.close().await.unwrap();
}

#[tokio::test]
async fn logout_retries_a_stale_family_snapshot_and_fences_later_issuance() {
    let (_file, repo) = TestFile::new().await;
    exercise_stale_family_retry(&repo).await;
}

#[tokio::test]
async fn concurrent_family_admission_and_logout_have_one_serialized_winner() {
    let (_file, repo) = TestFile::new().await;
    exercise_concurrent_admission_and_logout(&repo).await;
}

#[tokio::test]
async fn realm_capacity_commits_local_revocation_without_admitting_batch_and_recovers_after_delivery()
 {
    let (_file, repo) = TestFile::new().await;
    exercise_realm_capacity(&repo).await;
}

#[tokio::test]
async fn plain_revocation_retries_after_failed_write_and_survives_reopen() {
    let (file, repo) = TestFile::new().await;
    let original = session("retry", "realm");
    repo.create_session(&original).await.unwrap();
    let (entered, resume) = pause_next_write(&repo, true);
    let (failed, ()) = tokio::join!(
        repo.revoke_session(&original.id, Some(&original.realm_id)),
        async {
            entered.await.unwrap();
            resume.send(()).unwrap();
        }
    );
    assert!(failed.is_err());
    assert!(
        !repo
            .get_session(&original.id)
            .await
            .unwrap()
            .unwrap()
            .revoked
    );
    assert!(
        repo.revoke_session(&original.id, Some(&original.realm_id))
            .await
            .unwrap()
    );
    repo.close().await.unwrap();
    let reopened = file.reopen().await;
    assert!(
        reopened
            .get_session(&original.id)
            .await
            .unwrap()
            .unwrap()
            .revoked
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
                Some(&[]),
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
    use qid_core::event::{EventBus, EventKind, GLOBAL_EVENT_BUS};
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };

    let (_file, repo) = TestFile::new().await;
    for id in ["session-1", "session-overflow-after-rename"] {
        repo.create_session(&session(id, "realm-1")).await.unwrap();
    }
    let first = delivery("delivery-1", "session-1", "registration-1", 200);
    let (entered, resume) = fail_after_rename(&repo);
    let operation = tokio::spawn({
        let repo = repo.clone();
        async move {
            repo.revoke_session_and_enqueue_oidc_logout_deliveries(
                "session-1",
                "realm-1",
                Some(&[]),
                &[first],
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

    // Capacity overflow commits a candidate without outbox rows. A failure
    // reported after rename remains an error, but peers still need the event
    // that invalidates cached session state.
    let revoked_events = Arc::new(AtomicUsize::new(0));
    let observed = revoked_events.clone();
    let subscription = GLOBAL_EVENT_BUS.subscribe(move |event| {
        if event.kind == EventKind::SessionRevoked
            && event.payload["session_id"] == "session-overflow-after-rename"
        {
            observed.fetch_add(1, Ordering::SeqCst);
        }
    });
    let second = delivery(
        "delivery-overflow-after-rename",
        "session-overflow-after-rename",
        "registration-2",
        200,
    );
    let (entered, resume) = fail_after_rename(&repo);
    let operation = tokio::spawn({
        let repo = repo.clone();
        async move {
            repo.revoke_session_and_enqueue_oidc_logout_deliveries(
                "session-overflow-after-rename",
                "realm-1",
                Some(&[]),
                &[second],
                1,
            )
            .await
        }
    });
    entered.await.unwrap();
    resume.send(()).unwrap();
    assert!(operation.await.unwrap().is_err());
    assert!(
        repo.get_session("session-overflow-after-rename")
            .await
            .unwrap()
            .unwrap()
            .revoked
    );
    assert_eq!(revoked_events.load(Ordering::SeqCst), 1);
    assert!(GLOBAL_EVENT_BUS.unsubscribe(subscription));

    let queued = repo
        .claim_oidc_logout_deliveries(100, 110, 10)
        .await
        .unwrap();
    assert_eq!(queued.len(), 1);
    assert_eq!(queued[0].id, "delivery-1");
}
