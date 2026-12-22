use super::*;

pub(super) async fn resend_contract(repo: &impl FixtureRepository) {
    seed(repo).await;
    enroll(repo, "resend-device", "owner", 100).await;
    let c = quota_login("resend-login", "resend-device", "owner", 1000, 1600);
    expect_true(repo.login_at(&c, 3, 1002)).await;
    // Concurrent bad signatures must survive rotation; expected attempt state
    // is not an overwrite authority.
    expect_true(repo.attempt_push_login(&c, None, 1005)).await;
    let n = "e".repeat(64);
    expect_refused(repo.resend_at(&c, &n, 30, 3, 86400, 1031)).await;
    let admitted = repo
        .fixture_resend(&c, &c.browser_binding_verifier, &n, 3, 86400, 30, 1032)
        .await
        .unwrap()
        .expect("admitted snapshot");
    let mut current = stored_login(repo, &c).await;
    assert_eq!(admitted, current);
    let mut expected_new = c.clone();
    expected_new.attempt_count = 1;
    expected_new.nonce_verifier = n.clone();
    expected_new.resend_admitted_at.push(1032);
    assert_eq!(admitted, expected_new);
    // CAS covers history independently of the current nonce generation.
    let mut stale_history = current.clone();
    stale_history.resend_admitted_at.clear();
    expect_refused(repo.attempt_push_login(&stale_history, Some(PushDecision::Approve), 1033))
        .await;
    expect_refused(repo.resend_at(&stale_history, &"f".repeat(64), 1, 100, 86400, 1033)).await;
    for binding in ["d".repeat(64), "not-a-verifier".into()] {
        expect_none(repo.fixture_resend(&current, &binding, &"f".repeat(64), 100, 86400, 1, 1033))
            .await;
    }
    for nonce in [
        current.nonce_verifier.clone(),
        "raw-nonce".into(),
        "A".repeat(64),
    ] {
        expect_refused(repo.resend_at(&current, &nonce, 1, 100, 86400, 1033)).await;
    }
    for at in [999, 1001, 1031, 1032] {
        expect_refused(repo.resend_at(&current, &"f".repeat(64), 1, 100, 86400, at)).await;
    }
    assert_eq!(stored_login(repo, &c).await, admitted);
    assert_eq!(current.attempt_count, 1);
    assert_eq!(current.resend_admitted_at, vec![1032]);
    assert_eq!(current.created_at, c.created_at);
    assert_eq!(current.expires_at, c.expires_at);
    assert_eq!(current.max_attempts, c.max_attempts);
    expect_refused(repo.attempt_push_login(&c, Some(PushDecision::Approve), 1033)).await;
    expect_refused(repo.attempt_push_login(&c, Some(PushDecision::Deny), 1033)).await;
    let n2 = "f".repeat(64);
    let n3 = "a".repeat(64);
    let (a, b) = tokio::join!(
        repo.resend_at(&current, &n2, 30, 3, 86400, 1062),
        repo.resend_at(&current, &n3, 30, 3, 86400, 1062),
    );
    assert_eq!(u8::from(a.unwrap()) + u8::from(b.unwrap()), 1);
    current = stored_login(repo, &c).await;
    assert_eq!(current.resend_admitted_at, vec![1032, 1062]);
    assert_eq!(current.attempt_count, 1);
    // All three admissions count, irrespective of delivery or attempts.
    expect_refused(repo.resend_at(&current, &n, 30, 3, 86400, 1092)).await;
    let next = quota_login("resend-next", "resend-device", "owner", 1063, 1600);
    expect_refused(repo.login_at(&next, 3, 1063)).await;
    // In this short window only the resend counts; original issuance is older.
    expect_refused(repo.fixture_login(&next, 1, 2)).await;
    expect_refused(repo.resend_at(&current, &n, 1, 1, 2, 1063)).await;
    // A fresh initial issuance and a resend contend for the same last slot.
    let next = quota_login("resend-race", "resend-device", "owner", 1092, 1600);
    let (a, b) = tokio::join!(
        repo.login_at(&next, 4, 1092),
        repo.resend_at(&current, &n, 30, 4, 86400, 1092),
    );
    assert_eq!(u8::from(a.unwrap()) + u8::from(b.unwrap()), 1);
    current = stored_login(repo, &c).await;
    {
        let mut wrong = current.clone();
        // Each immutable/browser/owner mismatch must refuse without mutation.
        wrong.browser_binding_verifier = "e".repeat(64);
        expect_refused(repo.resend_at(&wrong, &n2, 1, 100, 86400, 1200)).await;
    }
    for field in ["realm", "user", "authenticator", "id"] {
        let mut wrong = current.clone();
        match field {
            "realm" => wrong.realm_id = "other".into(),
            "user" => wrong.user_id = "peer".into(),
            "authenticator" => wrong.authenticator_id = "missing".into(),
            _ => wrong.id = "missing".into(),
        }
        expect_refused(repo.resend_at(&wrong, &n2, 1, 100, 86400, 1200)).await;
    }
    expect_refused(repo.resend_at(&current, &n2, 30, 100, 86400, 1600)).await;
    for cooldown in [0, 601] {
        expect_refused(repo.resend_at(&current, &n2, cooldown, 100, 86400, 1200)).await;
    }
    expect_true(repo.attempt_push_login(&current, Some(PushDecision::Approve), 1200)).await;
    expect_refused(repo.resend_at(&current, &n2, 1, 100, 86400, 1201)).await;
    expect_true(repo.redeem_push_login(&current, &current.browser_binding_verifier, 1201)).await;
    expect_refused(repo.redeem_push_login(&current, &current.browser_binding_verifier, 1201)).await;
    expect_refused(repo.resend_at(&current, &n2, 1, 100, 86400, 1202)).await;

    let exhausted = quota_login("resend-exhausted", "resend-device", "owner", 2000, 2500);
    expect_true(repo.login_at(&exhausted, 100, 2000)).await;
    let (attempted, resent) = tokio::join!(
        repo.attempt_push_login(&exhausted, None, 2001),
        repo.resend_at(&exhausted, &n, 1, 100, 86400, 2001),
    );
    assert!(resent.unwrap());
    let exhausted = stored_login(repo, &exhausted).await;
    assert_eq!(exhausted.attempt_count, u32::from(attempted.unwrap()));
    assert_eq!(exhausted.resend_admitted_at, vec![2001]);
    for _ in exhausted.attempt_count..exhausted.max_attempts {
        expect_true(repo.attempt_push_login(&exhausted, None, 2001)).await;
    }
    expect_refused(repo.resend_at(&exhausted, &n, 1, 100, 86400, 2002)).await;
    let denied = quota_login("resend-denied", "resend-device", "owner", 2600, 2900);
    expect_true(repo.login_at(&denied, 100, 2600)).await;
    expect_true(repo.attempt_push_login(&denied, Some(PushDecision::Deny), 2601)).await;
    expect_refused(repo.resend_at(&denied, &n, 1, 100, 86400, 2602)).await;
    let decided = stored_login(repo, &denied).await;
    expect_refused(repo.resend_at(&decided, &n, 1, 100, 86400, 2602)).await;
    let revoked = quota_login("resend-revoked", "resend-device", "owner", 3000, 3500);
    expect_true(repo.login_at(&revoked, 100, 3000)).await;
    expect_true(repo.revoke_push_authenticator(&"realm".into(), "owner", "resend-device", 3001))
        .await;
    expect_refused(repo.resend_at(&revoked, &n, 1, 100, 86400, 3002)).await;

    // Expiry, not initial issuance, is the conservative quota-evidence horizon.
    let has_race = repo
        .get_push_login(&"realm".into(), "owner", "resend-race")
        .await
        .unwrap()
        .is_some();
    assert_eq!(
        repo.cleanup_expired_push_records(86400 + 1600, 1000, 86_400)
            .await
            .unwrap(),
        0
    );
    assert_eq!(
        repo.cleanup_expired_push_records(86400 + 1601, 1000, 86_400)
            .await
            .unwrap(),
        1 + u64::from(has_race)
    );
    expect_none(repo.get_push_login(&"realm".into(), "owner", &c.id)).await;
}

#[test]
fn push_resend_history_shape_is_bounded_and_fail_closed() {
    let c = login("shape", "device");
    for history in [
        vec![c.created_at - 1],
        vec![c.expires_at],
        vec![101, 101],
        vec![102, 101],
        vec![c.created_at + 1, c.created_at + 1],
        vec![c.created_at + 2, c.created_at + 1],
        vec![101; 600],
        (c.created_at..c.created_at + 601).collect(),
        vec![u64::MAX],
        vec![i64::MAX as u64 + 1],
    ] {
        let mut malformed = c.clone();
        malformed.resend_admitted_at = history;
        assert!(crate::push::validate_login_record(&malformed).is_err());
    }
    let mut c = c;
    let encoded = serde_json::to_value(&c).unwrap();
    let mut pre_resend = encoded.as_object().unwrap().clone();
    pre_resend.remove("resend_admitted_at");
    assert_eq!(
        serde_json::from_value::<PushLoginChallenge>(pre_resend.into()).unwrap(),
        c
    );
    c.resend_admitted_at = vec![c.created_at];
    assert!(crate::push::validate_login_record(&c).is_ok());
    assert!(crate::push::validate_login_issued(&c, c.created_at).is_err());
    c.expires_at = c.created_at + 600;
    c.resend_admitted_at = (c.created_at..c.expires_at).collect();
    assert_eq!(c.resend_admitted_at.len(), 600);
    assert!(crate::push::validate_login_record(&c).is_ok());
    c.resend_admitted_at = vec![c.created_at + 1];
    assert!(crate::push::validate_login_record(&c).is_ok());
    assert!(crate::push::validate_login_issued(&c, c.created_at + 1).is_err());
    assert!(crate::push::validate_login(&c).is_err());
    // Challenge lifetime is configured policy (ttl_seconds), not a storage cap.
    c.expires_at = c.created_at + 601;
    assert!(crate::push::validate_login_record(&c).is_ok());
}

pub(super) async fn resend_retention_contract(repo: &impl FixtureRepository) {
    seed(repo).await;
    enroll(repo, "retention-device", "owner", 100).await;
    for (id, issued) in [("retention-a", 1000), ("retention-b", 1001)] {
        let c = quota_login(id, "retention-device", "owner", issued, 1600);
        expect_true(repo.login_at(&c, 100, issued)).await;
        expect_true(repo.resend_at(&c, &"d".repeat(64), 1, 100, 86400, 1599)).await;
    }
    let now = 87401; // window starts at 1002: initial sends no longer count.
    assert_eq!(
        repo.cleanup_expired_push_records(now, 1, 86_400)
            .await
            .unwrap(),
        0
    );
    let next = quota_login(
        "retention-next",
        "retention-device",
        "owner",
        now,
        now + 600,
    );
    expect_refused(repo.login_at(&next, 2, now)).await;
    // Prove the count is exactly two resends, not zero or four sends.
    expect_true(repo.login_at(&next, 3, now)).await;
    expect_refused(repo.resend_at(&next, &"e".repeat(64), 1, 3, 86400, now + 1)).await;
    assert_eq!(
        repo.cleanup_expired_push_records(88000, 1, 86_400)
            .await
            .unwrap(),
        0
    );
    assert_eq!(
        repo.cleanup_expired_push_records(88001, 1, 86_400)
            .await
            .unwrap(),
        1
    );
    assert_eq!(
        repo.cleanup_expired_push_records(88001, 1, 86_400)
            .await
            .unwrap(),
        1
    );
    assert_eq!(
        repo.cleanup_expired_push_records(88001, 1, 86_400)
            .await
            .unwrap(),
        0
    );
    assert_eq!(stored_login(repo, &next).await, next);

    // The public API returns the exact committed snapshot, not a later read.
    let now = qid_core::util::now_seconds();
    let c = quota_login(
        "public-resend",
        "retention-device",
        "owner",
        now - 30,
        now + 300,
    );
    expect_true(repo.login_at(&c, 100, now - 30)).await;
    let nonce = "e".repeat(64);
    let admitted = repo
        .try_resend_push_login(&c, &c.browser_binding_verifier, &nonce, 100, 86400, 1)
        .await
        .unwrap()
        .expect("public resend admitted");
    assert_eq!(admitted, stored_login(repo, &c).await);
    assert_eq!(admitted.nonce_verifier, nonce);
    assert_eq!(admitted.resend_admitted_at.len(), 1);
    assert!(admitted.resend_admitted_at[0] >= now);
    expect_none(repo.try_resend_push_login(
        &c,
        &c.browser_binding_verifier,
        &"f".repeat(64),
        100,
        86400,
        1,
    ))
    .await;
    expect_true(repo.attempt_push_login(
        &admitted,
        Some(PushDecision::Approve),
        admitted.resend_admitted_at[0],
    ))
    .await;
    expect_true(repo.redeem_push_login(
        &admitted,
        &admitted.browser_binding_verifier,
        admitted.resend_admitted_at[0],
    ))
    .await;
    expect_refused(repo.redeem_push_login(
        &admitted,
        &admitted.browser_binding_verifier,
        admitted.resend_admitted_at[0],
    ))
    .await;
}
