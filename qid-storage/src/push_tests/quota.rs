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

push_backend_tests!(
    file_push_quota_cleanup_contract,
    sql_push_quota_cleanup_contract,
    quota_cleanup_contract,
    "qid-push-quota"
);

// Deterministic ordering of the two competing transitions: cleanup first makes
// proof impossible; activation first removes cleanup eligibility, even for an
// issuance old enough that an unchanged pending row would have been deleted.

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
push_backend_tests!(
    file_delayed_admission_cleanup_boundary,
    sql_delayed_admission_cleanup_boundary,
    delayed_admission_contract,
    "qid-delayed"
);

push_backend_tests!(
    file_push_resend_contract,
    sql_push_resend_contract,
    resend_contract,
    "qid-resend"
);

// Original issuance ages out before the resend. Cleanup must not erase the
// history that still suppresses both new challenges and further resends.

push_backend_tests!(
    file_push_resend_retention_and_public_snapshot,
    sql_push_resend_retention_and_public_snapshot,
    resend_retention_contract,
    "qid-resend-retention"
);

mod cleanup;
mod delayed_admission;
mod resend;

use cleanup::*;
use delayed_admission::*;
use resend::*;
