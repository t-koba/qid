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

async fn create_session_family_owner(repo: &SqlRepository, session_id: &str) {
    create_owner(repo).await;
    repo.create_client(&qid_core::test_helpers::sample_cross_realm_client(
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

fn token_family(id: &str, session_id: &str) -> qid_core::models::TokenFamily {
    qid_core::models::TokenFamily {
        id: id.into(),
        user_id: "user-1".into(),
        client_id: "client-registration-1".into(),
        client_registration_id: Some("registration-1".into()),
        realm_id: "realm-1".into(),
        current_refresh_hash: format!("refresh-{id}"),
        scopes: vec!["openid".into()],
        auth_time: Some(10),
        acr: None,
        amr: vec!["pwd".into()],
        audience: Vec::new(),
        resource: Vec::new(),
        authorization_details: None,
        sender_constraint: None,
        issued_at: 100,
        refresh_expires_at: Some(200),
        session_id: Some(session_id.into()),
        pairwise_subject: Some("pairwise-user-1".into()),
        revoked: false,
        userinfo_verified_claims: None,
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
            Some(&[]),
            std::slice::from_ref(&expired),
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
    db.cleanup().await;
}

#[tokio::test]
async fn logout_retries_a_stale_family_snapshot_and_fences_later_issuance() {
    let db = IsolatedDb::setup().await;
    let repo = db.repo();
    create_session_family_owner(repo, "session-1").await;

    let family = token_family("family-1", "session-1");
    assert!(
        repo.list_token_families_for_session("realm-1", "session-1")
            .await
            .unwrap()
            .is_empty()
    );
    repo.create_token_family(&family).await.unwrap();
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
        repo.create_token_family(&token_family("family-late", "session-1"))
            .await
            .is_err()
    );
    db.cleanup().await;
}

#[tokio::test]
async fn concurrent_family_admission_and_logout_have_one_serialized_winner() {
    let db = IsolatedDb::setup().await;
    let repo = db.repo();
    create_session_family_owner(repo, "session-race").await;
    let family = token_family("family-race", "session-race");
    let callback = delivery("delivery-race", "session-race", "registration-1", 200);
    let barrier = std::sync::Arc::new(tokio::sync::Barrier::new(3));
    let issue_barrier = barrier.clone();
    let issue = async {
        issue_barrier.wait().await;
        repo.create_token_family(&family).await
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
    db.cleanup().await;
}

#[tokio::test]
async fn realm_capacity_commits_local_revocation_without_admitting_batch_and_recovers_after_delivery()
 {
    let db = IsolatedDb::setup().await;
    let repo = db.repo();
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
