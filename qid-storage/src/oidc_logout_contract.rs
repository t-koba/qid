//! OIDC logout-delivery contract shared by the file and SQL suites.
//!
//! Each body runs unchanged against any [`Repository`]. The backend test
//! files supply their own fixture (a file repository with flush modes and
//! fault injection, or an isolated SQL database) and keep backend-only cases
//! to themselves.

use crate::prelude::*;
use crate::test_support::{account, delivery, session, token_family};
use qid_core::tenant::{RealmId, TenantId};
use qid_core::test_helpers::sample_cross_realm_client;

async fn create_owner<R: Repository>(repo: &R) {
    repo.create_realm(
        &TenantId("tenant-1".into()),
        &RealmId::from("realm-1"),
        "https://issuer.example",
        None,
    )
    .await
    .unwrap();
    repo.create_user(&account("user-1", "realm-1"))
        .await
        .unwrap();
}

async fn create_session_family_owner<R: Repository>(repo: &R, session_id: &str) {
    create_owner(repo).await;
    repo.create_client(&sample_cross_realm_client(
        "registration-1",
        "realm-1",
        "client-registration-1",
    ))
    .await
    .unwrap();
    repo.create_session(&session(session_id, "realm-1"))
        .await
        .unwrap();
}

/// Two concurrent revocations of one session: exactly one wins and the
/// session is revoked.
pub(crate) async fn exercise_concurrent_revocation_is_single_winner<R: Repository>(repo: &R) {
    let record = delivery("delivery-1", "session-1", "registration-1", 200);
    let (left, right) = tokio::join!(
        repo.revoke_session_and_enqueue_oidc_logout_deliveries(
            "session-1",
            "realm-1",
            Some(&[]),
            std::slice::from_ref(&record),
            4096,
        ),
        repo.revoke_session_and_enqueue_oidc_logout_deliveries(
            "session-1",
            "realm-1",
            Some(&[]),
            std::slice::from_ref(&record),
            4096,
        ),
    );
    let winners = [left.unwrap(), right.unwrap()]
        .into_iter()
        .filter(crate::traits::OidcLogoutRevocationResult::is_revoked)
        .count();
    assert_eq!(winners, 1);
    assert!(
        repo.get_session("session-1")
            .await
            .unwrap()
            .unwrap()
            .revoked
    );
}

/// Leases fence stale claims, retries are claimed again, and expired
/// deliveries are cleaned up rather than claimed.
pub(crate) async fn exercise_lease_fencing_and_expiry<R: Repository>(repo: &R) {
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
            Some(&[]),
            std::slice::from_ref(&expiring),
            4096,
        )
        .await
        .unwrap()
        .is_revoked()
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
}

/// A logout that races a family admission retries with the new member set
/// and then fences later issuance.
pub(crate) async fn exercise_stale_family_retry<R: Repository>(repo: &R) {
    create_session_family_owner(repo, "session-1").await;

    let family = token_family("family-1", "session-1");
    assert!(
        repo.list_token_families_for_session("realm-1", "session-1")
            .await
            .unwrap()
            .is_empty()
    );
    repo.create_token_family(&family, None).await.unwrap();
    let delivery = delivery("delivery-1", "session-1", "registration-1", 200);

    assert!(matches!(
        repo.revoke_session_and_enqueue_oidc_logout_deliveries(
            "session-1",
            "realm-1",
            Some(&[]),
            std::slice::from_ref(&delivery),
            4096,
        )
        .await
        .unwrap(),
        OidcLogoutRevocationResult::ParticipantsChanged
    ));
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

    let ids: Vec<_> = repo
        .list_token_families_for_session("realm-1", "session-1")
        .await
        .unwrap()
        .into_iter()
        .map(|family| family.id)
        .collect();
    assert_eq!(ids, ["family-1"]);
    assert!(
        repo.revoke_session_and_enqueue_oidc_logout_deliveries(
            "session-1",
            "realm-1",
            Some(&ids),
            &[delivery],
            4096,
        )
        .await
        .unwrap()
        .is_revoked()
    );
    assert!(
        repo.create_token_family(&token_family("family-late", "session-1"), None)
            .await
            .is_err()
    );
}

/// Family admission and logout serialize on the session: exactly one of
/// them observes the other's effect.
pub(crate) async fn exercise_concurrent_admission_and_logout<R: Repository>(repo: &R) {
    create_session_family_owner(repo, "session-race").await;
    let family = token_family("family-race", "session-race");
    let callback = delivery("delivery-race", "session-race", "registration-1", 200);
    let barrier = std::sync::Arc::new(tokio::sync::Barrier::new(3));
    let issue_barrier = barrier.clone();
    let issue = async {
        issue_barrier.wait().await;
        repo.create_token_family(&family, None).await
    };
    let logout_barrier = barrier.clone();
    let logout = async {
        logout_barrier.wait().await;
        repo.revoke_session_and_enqueue_oidc_logout_deliveries(
            "session-race",
            "realm-1",
            Some(&[]),
            &[],
            4096,
        )
        .await
    };
    let release = async { barrier.wait().await };
    let (issued, outcome, _) = tokio::join!(issue, logout, release);

    match outcome.unwrap() {
        OidcLogoutRevocationResult::ParticipantsChanged => {
            issued.expect("family admission must commit before logout detects the new member");
            let ids: Vec<_> = repo
                .list_token_families_for_session("realm-1", "session-race")
                .await
                .unwrap()
                .into_iter()
                .map(|family| family.id)
                .collect();
            assert_eq!(ids, ["family-race"]);
            assert!(
                repo.revoke_session_and_enqueue_oidc_logout_deliveries(
                    "session-race",
                    "realm-1",
                    Some(&ids),
                    &[callback],
                    4096,
                )
                .await
                .unwrap()
                .is_revoked()
            );
            let queued = repo
                .claim_oidc_logout_deliveries(100, 110, 10)
                .await
                .unwrap();
            assert_eq!(queued.len(), 1);
            assert_eq!(queued[0].client_registration_id, "registration-1");
        }
        OidcLogoutRevocationResult::RevokedDeliveriesNotAdmitted(_) => {
            panic!("an empty delivery batch cannot exceed realm capacity")
        }
        OidcLogoutRevocationResult::Revoked(_) => {
            assert!(
                issued.is_err(),
                "logout must prevent later family admission"
            );
            assert!(
                repo.list_token_families_for_session("realm-1", "session-race")
                    .await
                    .unwrap()
                    .is_empty()
            );
            assert!(
                repo.claim_oidc_logout_deliveries(100, 110, 1)
                    .await
                    .unwrap()
                    .is_empty()
            );
        }
        OidcLogoutRevocationResult::SessionUnavailable => {
            panic!("a live session must produce a serialized outcome")
        }
    }
}

/// Realm capacity revokes the session locally even when the delivery batch
/// is not admitted, and the queue recovers once the admitted delivery is
/// deleted.
pub(crate) async fn exercise_realm_capacity<R: Repository>(repo: &R) {
    create_owner(repo).await;
    for id in ["session-1", "session-2", "session-3"] {
        repo.create_session(&session(id, "realm-1")).await.unwrap();
    }
    let first = delivery("delivery-1", "session-1", "registration-1", 200);
    let second = delivery("delivery-2", "session-2", "registration-2", 200);
    let third = delivery("delivery-3", "session-3", "registration-3", 200);
    assert!(
        repo.revoke_session_and_enqueue_oidc_logout_deliveries(
            "session-1",
            "realm-1",
            Some(&[]),
            &[first],
            1,
        )
        .await
        .unwrap()
        .is_revoked()
    );
    let outcome = repo
        .revoke_session_and_enqueue_oidc_logout_deliveries(
            "session-2",
            "realm-1",
            Some(&[]),
            std::slice::from_ref(&second),
            1,
        )
        .await
        .unwrap();
    assert!(matches!(
        outcome,
        OidcLogoutRevocationResult::RevokedDeliveriesNotAdmitted(ref session)
            if session.id == "session-2"
    ));
    assert!(outcome.is_revoked());
    assert!(
        repo.get_session("session-2")
            .await
            .unwrap()
            .unwrap()
            .revoked
    );

    let claimed = repo
        .claim_oidc_logout_deliveries(100, 110, 10)
        .await
        .unwrap();
    assert_eq!(claimed.len(), 1);
    assert_eq!(claimed[0].id, "delivery-1");
    assert!(
        repo.delete_oidc_logout_delivery("delivery-1", claimed[0].lease_token.as_deref().unwrap())
            .await
            .unwrap()
    );
    assert!(
        repo.claim_oidc_logout_deliveries(100, 110, 10)
            .await
            .unwrap()
            .is_empty(),
        "the rejected batch must not remain queued"
    );
    assert!(
        repo.revoke_session_and_enqueue_oidc_logout_deliveries(
            "session-3",
            "realm-1",
            Some(&[]),
            &[third],
            1,
        )
        .await
        .unwrap()
        .is_revoked()
    );
    let claimed = repo
        .claim_oidc_logout_deliveries(100, 110, 10)
        .await
        .unwrap();
    assert_eq!(claimed.len(), 1);
    assert_eq!(claimed[0].id, "delivery-3");
}
