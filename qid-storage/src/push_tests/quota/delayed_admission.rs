use super::*;

pub(super) async fn delayed_admission_contract(repo: &impl FixtureRepository) {
    seed(repo).await;
    let old = quota_registration("delayed-old", "owner", 113599, 113700);
    expect_true(repo.registration_at(&old, 1, 113599)).await;
    enroll(repo, "delayed-device", "peer", 100).await;
    let old_login = quota_login(
        "delayed-old-login",
        "delayed-device",
        "peer",
        113598,
        113599,
    );
    expect_true(repo.login_at(&old_login, 1, 113598)).await;
    assert_eq!(
        repo.cleanup_expired_push_records(200000, 1000, 86_400)
            .await
            .unwrap(),
        2
    );
    let new = quota_registration("delayed-new", "owner", 199998, 200100);
    let new_login = quota_login(
        "delayed-new-login",
        "delayed-device",
        "peer",
        199998,
        200100,
    );
    expect_true(repo.registration_at(&new, 1, 200000)).await;
    expect_true(repo.login_at(&new_login, 1, 200000)).await;
    assert_eq!(
        expect_some(repo.get_push_registration(&"realm".into(), "owner", &new.authenticator.id))
            .await,
        new.clone()
    );
    assert_eq!(stored_login(repo, &new_login).await, new_login);
    // These expired rows must survive cleanup with cutoff 199999 and 200000.
    for now in [286399, 286400] {
        assert_eq!(
            repo.cleanup_expired_push_records(now, 1000, 86_400)
                .await
                .unwrap(),
            0
        );
    }
    let next = quota_registration("delayed-next", "owner", 286398, 286500);
    let next_login = quota_login(
        "delayed-next-login",
        "delayed-device",
        "peer",
        286398,
        286500,
    );
    for at in [286398, 286399] {
        expect_refused(repo.registration_at(&next, 1, at)).await;
        expect_refused(repo.login_at(&next_login, 1, at)).await;
    }
    expect_true(repo.registration_at(&next, 1, 286400)).await;
    expect_true(repo.login_at(&next_login, 1, 286400)).await;
    assert_eq!(
        repo.cleanup_expired_push_records(286501, 1000, 86_400)
            .await
            .unwrap(),
        2
    );
    // Neither future-created nor expired challenges can be admitted.
    let future = quota_registration("future", "owner", 400001, 400100);
    let expired = quota_registration("expired", "owner", 399900, 400000);
    expect_err(repo.registration_at(&future, 100, 400000)).await;
    expect_err(repo.registration_at(&expired, 100, 400000)).await;
    let future = quota_login("future-login", "delayed-device", "peer", 400001, 400100);
    let expired = quota_login("expired-login", "delayed-device", "peer", 399900, 400000);
    expect_err(repo.login_at(&future, 100, 400000)).await;
    expect_err(repo.login_at(&expired, 100, 400000)).await;

    // Admission time, not the earlier challenge creation time, bounds activation.
    let pending = registration("activation-clock"); // created 100, expires 200
    expect_true(repo.registration_at(&pending, 10, 150)).await;
    let realm = "realm".into();
    for verified in [true, false] {
        expect_refused(repo.attempt_push_registration(&pending, verified, 140)).await;
        assert_eq!(
            expect_some(repo.get_push_registration(&realm, "owner", &pending.authenticator.id))
                .await,
            pending.clone()
        );
        expect_none(repo.get_push_authenticator(&realm, "owner", &pending.authenticator.id)).await;
    }
    expect_true(repo.attempt_push_registration(&pending, true, 150)).await;
    let mut enrolled = pending.authenticator;
    enrolled.created_at = 150;
    assert_eq!(
        expect_some(repo.get_push_authenticator(&realm, "owner", &enrolled.id)).await,
        enrolled
    );
}
