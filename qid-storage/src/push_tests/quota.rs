use super::*;

fn quota_registration_in(
    realm: &str,
    id: &str,
    user: &str,
    created: u64,
    expires: u64,
) -> PushRegistrationChallenge {
    let mut c = registration(id);
    c.authenticator.realm_id = realm.into();
    c.authenticator.user_id = user.into();
    c.authenticator.created_at = created;
    c.expires_at = expires;
    c
}
fn quota_registration(
    id: &str,
    user: &str,
    created: u64,
    expires: u64,
) -> PushRegistrationChallenge {
    quota_registration_in("realm", id, user, created, expires)
}
fn quota_login_in(
    realm: &str,
    id: &str,
    auth: &str,
    user: &str,
    created: u64,
    expires: u64,
) -> PushLoginChallenge {
    let mut c = login(id, auth);
    c.realm_id = realm.into();
    c.user_id = user.into();
    c.created_at = created;
    c.expires_at = expires;
    c
}
fn quota_login(id: &str, auth: &str, user: &str, created: u64, expires: u64) -> PushLoginChallenge {
    quota_login_in("realm", id, auth, user, created, expires)
}
async fn enroll_in(repo: &impl FixtureRepository, realm: &str, id: &str, user: &str, created: u64) {
    let c = quota_registration_in(realm, id, user, created, created + 10_000);
    expect_true(repo.fixture_registration(&c, 10_000, 86_400)).await;
    expect_true(repo.attempt_push_registration(&c, true, created + 10)).await;
}
async fn enroll(repo: &impl FixtureRepository, id: &str, user: &str, created: u64) {
    enroll_in(repo, "realm", id, user, created).await;
}

async fn quota_cleanup_contract(repo: &impl FixtureRepository) {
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

push_backend_tests!(
    file_push_quota_cleanup_contract,
    sql_push_quota_cleanup_contract,
    quota_cleanup_contract,
    "qid-push-quota"
);

// Deterministic ordering of the two competing transitions: cleanup first makes
// proof impossible; activation first removes cleanup eligibility, even for an
// issuance old enough that an unchanged pending row would have been deleted.
async fn cleanup_activation_contract(repo: &impl FixtureRepository) {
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

push_backend_tests!(
    file_cleanup_activation_and_retention_guards,
    sql_cleanup_activation_and_retention_guards,
    cleanup_activation_contract,
    "qid-push-guards"
);

#[async_trait::async_trait]
pub(super) trait FixtureRepository: Repository {
    async fn resend_at(
        &self,
        c: &PushLoginChallenge,
        nonce: &str,
        cooldown: u64,
        max: u32,
        window: u64,
        at: u64,
    ) -> qid_core::QidResult<bool> {
        self.fixture_resend(
            c,
            &c.browser_binding_verifier,
            nonce,
            max,
            window,
            cooldown,
            at,
        )
        .await
        .map(|row| row.is_some())
    }
    #[allow(clippy::too_many_arguments)]
    async fn fixture_resend(
        &self,
        c: &PushLoginChallenge,
        binding: &str,
        nonce: &str,
        max: u32,
        window: u64,
        cooldown: u64,
        at: u64,
    ) -> qid_core::QidResult<Option<PushLoginChallenge>>;

    async fn registration_at(
        &self,
        c: &PushRegistrationChallenge,
        max: u32,
        at: u64,
    ) -> qid_core::QidResult<bool>;
    async fn login_at(
        &self,
        c: &PushLoginChallenge,
        max: u32,
        at: u64,
    ) -> qid_core::QidResult<bool>;
    async fn fixture_registration(
        &self,
        c: &PushRegistrationChallenge,
        max: u32,
        window: u64,
    ) -> qid_core::QidResult<bool>;
    async fn fixture_login(
        &self,
        c: &PushLoginChallenge,
        max: u32,
        window: u64,
    ) -> qid_core::QidResult<bool>;
}
macro_rules! fixture_repo {
    ($repo:ty) => {
        #[async_trait::async_trait]
        impl FixtureRepository for $repo {
            async fn fixture_resend(
                &self,
                c: &PushLoginChallenge,
                binding: &str,
                nonce: &str,
                max: u32,
                window: u64,
                cooldown: u64,
                at: u64,
            ) -> qid_core::QidResult<Option<PushLoginChallenge>> {
                self.resend_push_login(
                    c,
                    binding,
                    nonce,
                    max,
                    window,
                    cooldown,
                    crate::push::AdmissionClock::at(at),
                )
                .await
            }

            async fn registration_at(
                &self,
                c: &PushRegistrationChallenge,
                max: u32,
                at: u64,
            ) -> qid_core::QidResult<bool> {
                self.issue_push_registration(c, max, 86400, crate::push::AdmissionClock::at(at))
                    .await
            }
            async fn login_at(
                &self,
                c: &PushLoginChallenge,
                max: u32,
                at: u64,
            ) -> qid_core::QidResult<bool> {
                self.issue_push_login(c, max, 86400, crate::push::AdmissionClock::at(at))
                    .await
            }
            async fn fixture_registration(
                &self,
                c: &PushRegistrationChallenge,
                max: u32,
                window: u64,
            ) -> qid_core::QidResult<bool> {
                let at = c.authenticator.created_at;
                self.issue_push_registration(c, max, window, crate::push::AdmissionClock::at(at))
                    .await
            }
            async fn fixture_login(
                &self,
                c: &PushLoginChallenge,
                max: u32,
                window: u64,
            ) -> qid_core::QidResult<bool> {
                let at = c.created_at;
                self.issue_push_login(c, max, window, crate::push::AdmissionClock::at(at))
                    .await
            }
        }
    };
}
fixture_repo!(FileRepository);
fixture_repo!(SqlRepository);

// A challenge was prepared at 199998, then waited behind cleanup until 200000.
// Under actual-admission semantics the old 113599 row is no longer in its
// window (which starts at 113601), so the first new issuance is allowed. It
// must be recorded at 200000, NOT at the stale creation time 199998: otherwise
// cleanup or the next rolling quota could forget it two seconds too early.
async fn delayed_admission_contract(repo: &impl FixtureRepository) {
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
push_backend_tests!(
    file_delayed_admission_cleanup_boundary,
    sql_delayed_admission_cleanup_boundary,
    delayed_admission_contract,
    "qid-delayed"
);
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

async fn resend_contract(repo: &impl FixtureRepository) {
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

push_backend_tests!(
    file_push_resend_contract,
    sql_push_resend_contract,
    resend_contract,
    "qid-resend"
);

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

// Original issuance ages out before the resend. Cleanup must not erase the
// history that still suppresses both new challenges and further resends.
async fn resend_retention_contract(repo: &impl FixtureRepository) {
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

push_backend_tests!(
    file_push_resend_retention_and_public_snapshot,
    sql_push_resend_retention_and_public_snapshot,
    resend_retention_contract,
    "qid-resend-retention"
);
