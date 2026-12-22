use super::*;

#[tokio::test]
async fn revocation_invalidates_pending_and_approved_logins() {
    for approve in [false, true] {
        let f = fixture(true, true, false).await;
        let key = enroll(&f).await;
        let (cookie, d) = pending(&f).await;
        if approve {
            assert_eq!(
                decide(&f, &key, &d, PushDecision::Approve).await.status(),
                StatusCode::NO_CONTENT
            );
        }
        assert!(
            f.state
                .repo
                .revoke_push_authenticator(&"corp".into(), "user-1", "device", util::now_seconds())
                .await
                .unwrap()
        );
        refused(&decide(&f, &key, &d, PushDecision::Approve).await);
        refused(&finish(&f, Some(&cookie), &d).await);
        refused(&resend(&f, Some(&cookie), &d).await);
        no_sessions(&f).await;
    }
}
