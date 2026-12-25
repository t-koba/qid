use super::*;
use qid_core::models::{PushAuthenticator, PushPublicJwk, PushRegistrationChallenge};

mod oid4vci_wallet;
mod par_endpoint;
mod shared_signal_shutdown;

#[tokio::test]
async fn live_file_protocol_cleanup_reclaims_expired_push_records() {
    let (_state_dir, repo) = test_repo("live-file-push-cleanup").await;
    let realm: RealmId = "corp".into();
    repo.create_realm(
        &TenantId::from("tenant"),
        &realm,
        "https://id.example.com/realms/corp",
        None,
    )
    .await
    .unwrap();
    repo.create_user(&User {
        id: "cleanup-user".into(),
        realm_id: realm.0.clone(),
        email: None,
        email_verified: false,
        display_name: None,
        failed_login_attempts: 0,
        locked_until: None,
        org: None,
    })
    .await
    .unwrap();

    let now = qid_core::util::now_seconds();
    for (id, expires_at) in [("expired-push", now + 300), ("live-push", now + 200_000)] {
        let challenge = PushRegistrationChallenge {
            authenticator: PushAuthenticator {
                id: id.into(),
                realm_id: realm.0.clone(),
                user_id: "cleanup-user".into(),
                destination: "provider-reference".into(),
                device_name: "Test phone".into(),
                device_platform: "test".into(),
                public_jwk: PushPublicJwk::EC {
                    crv: "P-256".into(),
                    x: "public-x".into(),
                    y: "public-y".into(),
                },
                created_at: now,
                revoked_at: None,
            },
            nonce_verifier: "a".repeat(64),
            expires_at,
            max_attempts: 3,
            attempt_count: 0,
        };
        assert!(
            repo.try_issue_push_registration(&challenge, 10, 3600)
                .await
                .unwrap()
        );
    }

    cleanup_file_protocol_state(repo.as_ref(), now + 100_000, 100, 86_400).await;

    assert!(
        repo.get_push_registration(&realm, "cleanup-user", "expired-push")
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        repo.get_push_registration(&realm, "cleanup-user", "live-push")
            .await
            .unwrap()
            .is_some()
    );
}
