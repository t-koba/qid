use super::*;

pub(super) async fn quota_cleanup_contract(repo: &impl FixtureRepository) {
    seed(repo).await;
    let realm: RealmId = "realm".into();
    let other: RealmId = "other".into();

    // Retention is a per-call policy: a wider window keeps history that a
    // narrower one later deletes, and the quota window follows the same bound.
    let now = 700_000u64;
    let day = 86_400;
    let week = 7 * day;
    let issued = now - 2 * day;
    let reg = quota_registration("changing-reg", "owner", issued, issued + 1000);
    expect_true(repo.fixture_registration(&reg, 1, day)).await;
    enroll(repo, "changing-device", "owner", 1_000).await;
    let lg = quota_login(
        "changing-login",
        "changing-device",
        "owner",
        issued,
        issued + 500,
    );
    expect_true(repo.fixture_login(&lg, 1, day)).await;

    // Stage a week of history before widening the one-day issuance window.
    repo.cleanup_expired_push_records(now, 1000, week)
        .await
        .unwrap();
    let next_reg = quota_registration("next-reg", "owner", now, now + 1000);
    let next_login = quota_login("next-login", "changing-device", "owner", now, now + 500);
    expect_refused(repo.fixture_registration(&next_reg, 1, week)).await;
    expect_refused(repo.fixture_login(&next_login, 1, week)).await;

    assert_eq!(
        repo.cleanup_expired_push_records(now, 1000, 86_400)
            .await
            .unwrap(),
        2
    );
    expect_none(repo.get_push_registration(&realm, "owner", "changing-reg")).await;
    expect_none(repo.get_push_login(&realm, "owner", "changing-login")).await;

    let now = 200_000u64; // retention cutoff: 113_600

    // Cleanup runs first on an isolated owner so later quota windows stay exact.
    // Deletes only expired rows issued strictly before the cutoff.
    expect_true(repo.fixture_registration(
        &quota_registration_in("other", "qc-old", "foreign", 1_000, 2_000),
        10_000,
        86_400,
    ))
    .await;
    let old_auth = quota_registration_in("other", "qc-enrolled", "foreign", 1_000, 50_000);
    expect_true(repo.fixture_registration(&old_auth, 10_000, 86_400)).await;
    expect_true(repo.attempt_push_registration(&old_auth, true, 1_100)).await;
    expect_true(repo.revoke_push_authenticator(&other, "foreign", "qc-enrolled", 1_200)).await;
    expect_true(repo.fixture_registration(
        &quota_registration_in("other", "qc-fresh", "foreign", 199_000, 300_000),
        10_000,
        86_400,
    ))
    .await;
    enroll_in(repo, "other", "qc-dev", "foreign", 1_000).await;
    let ql1 = quota_login_in("other", "qc-login-1", "qc-dev", "foreign", 1_200, 1_300);
    expect_true(repo.fixture_login(&ql1, 10_000, 86_400)).await;
    let ql2 = quota_login_in("other", "qc-login-2", "qc-dev", "foreign", 1_400, 1_500);
    expect_true(repo.fixture_login(&ql2, 10_000, 86_400)).await;
    expect_true(repo.attempt_push_login(&ql2, Some(PushDecision::Approve), 1_450)).await;
    expect_true(repo.redeem_push_login(&ql2, &ql2.browser_binding_verifier, 1_460)).await;
    assert_eq!(
        repo.cleanup_expired_push_records(now, 100, 86_400)
            .await
            .unwrap(),
        3
    );
    expect_none(repo.get_push_registration(&other, "foreign", "qc-old")).await;
    expect_none(repo.get_push_login(&other, "foreign", "qc-login-1")).await;
    expect_none(repo.get_push_login(&other, "foreign", "qc-login-2")).await;
    // Enrolled/revoked rows, unexpired rows and the device that authorized the
    // deleted logins all survive.
    expect_some(repo.get_push_registration(&other, "foreign", "qc-fresh")).await;
    assert_eq!(
        expect_some(repo.get_push_authenticator(&other, "foreign", "qc-enrolled"))
            .await
            .revoked_at,
        Some(1_200)
    );
    expect_some(repo.get_push_authenticator(&other, "foreign", "qc-dev")).await;

    // Registration quota boundary: the third issuance in the window is suppressed
    // without writing, while IDs and accounts stay conflicts, never suppression.
    let r1 = quota_registration("qr-1", "owner", 10_000, 20_000);
    let r2 = quota_registration("qr-2", "owner", 10_010, 20_000);
    let r3 = quota_registration("qr-3", "owner", 10_020, 20_000);
    expect_true(repo.fixture_registration(&r1, 2, 60)).await;
    expect_true(repo.fixture_registration(&r2, 2, 60)).await;
    expect_refused(repo.fixture_registration(&r3, 2, 60)).await;
    expect_none(repo.get_push_registration(&realm, "owner", "qr-3")).await;
    let mut dup = r1.clone();
    dup.authenticator.destination = "replacement".into();
    expect_conflict(repo.fixture_registration(&dup, 2, 60).await);
    expect_conflict(
        repo.fixture_registration(
            &quota_registration("qr-ghost", "missing", 10_030, 20_000),
            2,
            60,
        )
        .await,
    );
    // Owner isolation: another user has a separate budget.
    expect_true(repo.fixture_registration(
        &quota_registration("qr-peer-1", "peer", 10_010, 20_000),
        1,
        60,
    ))
    .await;

    // A consumed issuance still counts against the budget while retained.
    enroll(repo, "qd-3", "owner", 4_900).await;
    let consumed = quota_login("ql-consumed", "qd-3", "owner", 5_000, 5_600);
    expect_true(repo.fixture_login(&consumed, 1, 10_000)).await;
    expect_true(repo.attempt_push_login(&consumed, Some(PushDecision::Approve), 5_400)).await;
    expect_true(repo.redeem_push_login(&consumed, &consumed.browser_binding_verifier, 5_500)).await;
    expect_refused(repo.fixture_login(
        &quota_login("ql-after-consume", "qd-3", "owner", 5_500, 6_100),
        1,
        10_000,
    ))
    .await;

    // Login quota: one password success shares its budget across devices, and
    // registration issuance never consumes it.
    enroll(repo, "qd-1", "owner", 9_000).await;
    enroll(repo, "qd-2", "owner", 9_000).await;
    enroll(repo, "qp-1", "peer", 9_000).await;
    let l1 = quota_login("ql-1", "qd-1", "owner", 10_000, 10_600);
    expect_true(repo.fixture_login(&l1, 1, 60)).await;
    expect_refused(repo.fixture_login(
        &quota_login("ql-2", "qd-2", "owner", 10_010, 10_610),
        1,
        60,
    ))
    .await;
    expect_none(repo.get_push_login(&realm, "owner", "ql-2")).await;
    expect_true(repo.fixture_login(
        &quota_login("ql-peer-1", "qp-1", "peer", 10_010, 10_610),
        1,
        60,
    ))
    .await;
    // Purpose isolation: the peer login above does not consume the peer
    // registration budget, and vice versa.
    expect_true(repo.fixture_registration(
        &quota_registration("qr-peer-2", "peer", 11_010, 20_000),
        1,
        60,
    ))
    .await;
    expect_refused(repo.fixture_login(
        &quota_login("ql-peer-2", "qp-1", "peer", 10_020, 10_620),
        1,
        60,
    ))
    .await;

    // Expired undecided (delivery-failed) and denied issuance still counts.
    // The isolated owner has no other logins, so suppression is exact.
    enroll_in(repo, "other", "qf-4", "foreign", 90).await;
    expect_true(repo.fixture_login(
        &quota_login_in("other", "ql-expired", "qf-4", "foreign", 100, 150),
        1,
        60,
    ))
    .await;
    expect_refused(repo.fixture_login(
        &quota_login_in("other", "ql-after-expiry", "qf-4", "foreign", 200, 800),
        1,
        101,
    ))
    .await;
    enroll_in(repo, "other", "qf-5", "foreign", 290).await;
    let denied = quota_login_in("other", "ql-denied", "qf-5", "foreign", 300, 900);
    expect_true(repo.fixture_login(&denied, 1, 60)).await;
    expect_true(repo.attempt_push_login(&denied, Some(PushDecision::Deny), 400)).await;
    expect_refused(repo.fixture_login(
        &quota_login_in("other", "ql-after-deny", "qf-5", "foreign", 500, 1100),
        1,
        201,
    ))
    .await;

    // Admission race: exactly the budget is admitted, the rest is suppressed.
    let c0 = quota_registration("qrace-0", "owner", 30_000, 60_000);
    let c1 = quota_registration("qrace-1", "owner", 30_001, 60_000);
    let c2 = quota_registration("qrace-2", "owner", 30_002, 60_000);
    let c3 = quota_registration("qrace-3", "owner", 30_003, 60_000);
    let c4 = quota_registration("qrace-4", "owner", 30_004, 60_000);
    let (a, b, c, d, e) = tokio::join!(
        repo.fixture_registration(&c0, 2, 60),
        repo.fixture_registration(&c1, 2, 60),
        repo.fixture_registration(&c2, 2, 60),
        repo.fixture_registration(&c3, 2, 60),
        repo.fixture_registration(&c4, 2, 60)
    );
    assert_eq!(
        [a, b, c, d, e]
            .into_iter()
            .map(|r| r.unwrap())
            .filter(|admitted| *admitted)
            .count(),
        2
    );
    expect_refused(repo.fixture_registration(
        &quota_registration("qrace-5", "owner", 30_005, 60_000),
        2,
        60,
    ))
    .await;

    // Activation preserves the original issuance time for quota accounting.
    let ra = quota_registration("qact-a", "owner", 50_000, 90_000);
    expect_true(repo.fixture_registration(&ra, 1, 100)).await;
    expect_true(repo.attempt_push_registration(&ra, true, 50_090)).await;
    expect_true(repo.fixture_registration(
        &quota_registration("qact-b", "owner", 50_100, 90_000),
        1,
        100,
    ))
    .await;
    expect_refused(repo.fixture_registration(
        &quota_registration("qact-c", "owner", 50_101, 90_000),
        1,
        100,
    ))
    .await;
    let pa = quota_registration("qact-peer-a", "peer", 60_000, 90_000);
    expect_true(repo.fixture_registration(&pa, 1, 100)).await;
    expect_true(repo.attempt_push_registration(&pa, true, 60_010)).await;
    expect_refused(repo.fixture_registration(
        &quota_registration("qact-peer-b", "peer", 60_020, 90_000),
        1,
        100,
    ))
    .await;

    // Cleanup/admission interaction: every retained countable row is deleted at
    // once, then the surviving window still suppresses until it slides.
    // Pending regs qr-1, qr-2, two race winners, qact-b, qr-peer-1, qr-peer-2
    // plus logins l1, ql-consumed, ql-peer-1, ql-expired and ql-denied: 12 rows.
    assert_eq!(
        repo.cleanup_expired_push_records(now, 100, 86_400)
            .await
            .unwrap(),
        12
    );
    let recent = quota_registration("qc-recent", "peer", 199_000, 300_000);
    expect_true(repo.fixture_registration(&recent, 1, 86_400)).await;
    assert_eq!(
        repo.cleanup_expired_push_records(now, 100, 86_400)
            .await
            .unwrap(),
        0
    );
    expect_refused(repo.fixture_registration(
        &quota_registration("qc-recent-x", "peer", 199_500, 300_000),
        1,
        86_400,
    ))
    .await;
    expect_true(repo.fixture_registration(
        &quota_registration("qc-recent-y", "peer", 300_000, 400_000),
        1,
        86_400,
    ))
    .await;

    // The per-call bound deletes oldest-first across both tables.
    for i in 0..3 {
        repo.fixture_registration(
            &quota_registration(&format!("qc-bulk-{i}"), "owner", 2_000 + i, 3_000),
            10_000,
            86_400,
        )
        .await
        .map(|issued| assert!(issued))
        .unwrap();
    }
    assert_eq!(
        repo.cleanup_expired_push_records(now, 2, 86_400)
            .await
            .unwrap(),
        2
    );
    assert_eq!(
        repo.cleanup_expired_push_records(now, 2, 86_400)
            .await
            .unwrap(),
        1
    );
    assert_eq!(
        repo.cleanup_expired_push_records(now, 2, 86_400)
            .await
            .unwrap(),
        0
    );

    // Invalid budgets and timestamps fail closed, never suppress.
    let bad = quota_registration("qc-bad", "owner", 10_000, 20_000);
    let bad_login = quota_login("qc-bad-login", "qd-1", "owner", 10_000, 10_600);
    for (max, window) in [(0, 60), (1, 0)] {
        expect_badrequest(repo.fixture_registration(&bad, max, window).await);
        expect_badrequest(repo.fixture_login(&bad_login, max, window).await);
    }
    // Windows beyond one day stay admissible for both budgets: only a zero
    // window is rejected.
    let wide = quota_registration("qc-wide", "owner", 300_000, 400_000);
    expect_true(repo.fixture_registration(&wide, 1, 200_000)).await;
    enroll(repo, "qc-wide-device", "owner", 1000).await;
    let wide_login = quota_login("qc-wide-login", "qc-wide-device", "owner", 300_000, 300_600);
    expect_true(repo.fixture_login(&wide_login, 1, 200_000)).await;
    let mut huge = bad.clone();
    huge.authenticator.created_at = u64::MAX;
    expect_badrequest(repo.fixture_registration(&huge, 1, 60).await);
    expect_badrequest(repo.cleanup_expired_push_records(now, 0, 86_400).await);
    for limit in [1001, u32::MAX] {
        expect_badrequest(repo.cleanup_expired_push_records(now, limit, 86_400).await);
    }
    expect_badrequest(
        repo.cleanup_expired_push_records(u64::MAX, 10, 86_400)
            .await,
    );
    // A zero retention is rejected like a zero limit.
    expect_badrequest(repo.cleanup_expired_push_records(now, 1000, 0).await);
}

pub(super) async fn cleanup_activation_contract(repo: &impl FixtureRepository) {
    seed(repo).await;
    let realm = "realm".into();
    let now = 200_000;
    let deleted = quota_registration("cleanup-first", "owner", 1000, 2000);
    expect_true(repo.fixture_registration(&deleted, 10, 86400)).await;
    assert_eq!(
        repo.cleanup_expired_push_records(now, 1, 86_400)
            .await
            .unwrap(),
        1
    );
    expect_refused(repo.attempt_push_registration(&deleted, true, 1500)).await;

    let activated = quota_registration("activate-first", "owner", 1000, 2000);
    expect_true(repo.fixture_registration(&activated, 10, 86400)).await;
    expect_true(repo.attempt_push_registration(&activated, true, 1500)).await;
    assert_eq!(
        repo.cleanup_expired_push_records(now, 1, 86_400)
            .await
            .unwrap(),
        0
    );
    expect_some(repo.get_push_authenticator(&realm, "owner", "activate-first")).await;

    // Also exercise overlapping calls without relying on task scheduling or
    // sleeps. Whichever obtains the write lock first determines the only valid
    // outcome: deleted and unactivatable, or enrolled and undeletable.
    let racing = quota_registration("cleanup-race", "owner", 1000, 2000);
    expect_true(repo.fixture_registration(&racing, 10, 86400)).await;
    let (activated, deleted) = tokio::join!(
        repo.attempt_push_registration(&racing, true, 1500),
        repo.cleanup_expired_push_records(now, 1, 86_400),
    );
    let activated = activated.unwrap();
    assert_eq!(deleted.unwrap(), u64::from(!activated));
    assert_eq!(
        repo.get_push_authenticator(&realm, "owner", "cleanup-race")
            .await
            .unwrap()
            .is_some(),
        activated
    );

    // Original registration issuance and immutable login expiry each retain
    // equality at the retention cutoff. Live rows also remain. The live login
    // and boundary registration still suppress concurrent owner-wide issuance.
    for c in [
        quota_registration("old-live", "owner", 1000, 300_000),
        quota_registration("retention-edge", "owner", 113_600, 113_700),
    ] {
        expect_true(repo.fixture_registration(&c, 10, 86400)).await;
    }
    for c in [
        quota_login(
            "old-live-login",
            "activate-first",
            "owner",
            now - 100,
            now + 100,
        ),
        quota_login(
            "retention-edge-login",
            "activate-first",
            "owner",
            113_500,
            113_600,
        ),
    ] {
        expect_true(repo.fixture_login(&c, 10, 86400)).await;
    }
    assert_eq!(
        repo.cleanup_expired_push_records(now, 1000, 86_400)
            .await
            .unwrap(),
        0
    );
    expect_refused(repo.fixture_registration(
        &quota_registration("edge-suppressed", "owner", now - 1, now + 100),
        1,
        86400,
    ))
    .await;
    expect_refused(repo.fixture_login(
        &quota_login(
            "edge-suppressed-login",
            "activate-first",
            "owner",
            now - 1,
            now + 100,
        ),
        1,
        86400,
    ))
    .await;
    assert_eq!(
        repo.cleanup_expired_push_records(now + 1, 1000, 86_400)
            .await
            .unwrap(),
        2
    );
    expect_some(repo.get_push_registration(&realm, "owner", "old-live")).await;
    expect_some(repo.get_push_login(&realm, "owner", "old-live-login")).await;
    expect_true(repo.revoke_push_authenticator(&realm, "owner", "activate-first", 1600)).await;
    assert_eq!(
        repo.cleanup_expired_push_records(now, 1000, 86_400)
            .await
            .unwrap(),
        0
    );
    assert_eq!(
        expect_some(repo.get_push_authenticator(&realm, "owner", "activate-first"))
            .await
            .revoked_at,
        Some(1600)
    );
}

#[tokio::test]
async fn file_cleanup_restores_only_removed_rows_on_write_failure() {
    let dir = std::env::temp_dir().join(format!("qid-cleanup-rollback-{}", ulid::Ulid::new()));
    let path = dir.join("store.json");
    let repo = FileRepository::new(path.to_str().unwrap()).await.unwrap();
    repo.migrate().await.unwrap();
    seed(&repo).await;
    let r = quota_registration("old-pending", "owner", 100, 200);
    expect_true(repo.registration_at(&r, 100, 100)).await;
    enroll(&repo, "device", "owner", 100).await;
    let c = quota_login("old-login", "device", "owner", 120, 200);
    expect_true(repo.login_at(&c, 100, 120)).await;
    for limit in [1, 2] {
        let disk = std::fs::read(&path).unwrap();
        let stage_block = path.with_added_extension("stage");
        let _ = std::fs::remove_dir_all(&stage_block);
        std::fs::write(&stage_block, b"block").unwrap();
        expect_err(repo.cleanup_expired_push_records(200000, limit, 86_400)).await;
        assert_eq!(
            expect_some(repo.get_push_registration(&"realm".into(), "owner", "old-pending")).await,
            r.clone()
        );
        assert_eq!(stored_login(&repo, &c).await, c);
        assert_eq!(std::fs::read(&path).unwrap(), disk);
        std::fs::remove_file(path.with_added_extension("stage")).unwrap();
    }
    assert_eq!(
        repo.cleanup_expired_push_records(200000, 2, 86_400)
            .await
            .unwrap(),
        2
    );
    drop(repo);
    std::fs::remove_dir_all(dir).unwrap();
}
