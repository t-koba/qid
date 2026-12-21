//! Repository traits for push delivery.

use async_trait::async_trait;
use qid_core::{error::QidResult, models::*, tenant::RealmId};

#[async_trait]
pub trait PushRepository: Send + Sync + 'static {
    /// Returns pending state only (including expired/exhausted rows), never enrolled state.
    async fn get_push_registration(
        &self,
        realm: &RealmId,
        user: &str,
        id: &str,
    ) -> QidResult<Option<PushRegistrationChallenge>>;
    async fn attempt_push_registration(
        &self,
        expected: &PushRegistrationChallenge,
        verified: bool,
        now: u64,
    ) -> QidResult<bool>;
    /// Returns enrolled state, including revoked tombstones; pending rows return None.
    async fn get_push_authenticator(
        &self,
        realm: &RealmId,
        user: &str,
        id: &str,
    ) -> QidResult<Option<PushAuthenticator>>;
    /// Includes revoked tombstones; callers select active registrations explicitly.
    async fn list_push_authenticators(
        &self,
        realm: &RealmId,
        user: &str,
    ) -> QidResult<Vec<PushAuthenticator>>;
    async fn revoke_push_authenticator(
        &self,
        realm: &RealmId,
        user: &str,
        id: &str,
        now: u64,
    ) -> QidResult<bool>;
    async fn get_push_login(
        &self,
        realm: &RealmId,
        user: &str,
        id: &str,
    ) -> QidResult<Option<PushLoginChallenge>>;
    async fn attempt_push_login(
        &self,
        expected: &PushLoginChallenge,
        decision: Option<PushDecision>,
        now: u64,
    ) -> QidResult<bool>;
    /// `binding_verifier` is computed by the service from the browser-held secret.
    async fn redeem_push_login(
        &self,
        expected: &PushLoginChallenge,
        binding_verifier: &str,
        now: u64,
    ) -> QidResult<bool>;
    /// Atomically admit a registration issuance under a rolling owner-wide budget.
    /// The budget key is realm + user + purpose (`registration`); the
    /// authenticator ID is never part of the key, so parallel devices share it.
    /// Counts every row of that key issued at or after
    /// `admitted_at.saturating_sub(window_seconds - 1)` — pending, enrolled and
    /// revoked alike — including expired rows. Admission time is sampled from
    /// the trusted server clock only after storage and owner/purpose locks are held,
    /// and persisted separately from lifecycle creation/expiry. Requires
    /// `created_at <= admitted_at < expires_at`; creation is never quota authority. `true` means inserted; `false`
    /// means suppressed with no write. Invalid shape, budget (`max_issuances`
    /// and `window_seconds` must be positive) or timestamps that do not
    /// fit signed storage are `BadRequest`; duplicate IDs and missing accounts
    /// are `Conflict`, never suppression. These are the only issuance entry points.
    async fn try_issue_push_registration(
        &self,
        challenge: &PushRegistrationChallenge,
        max_issuances: u32,
        window_seconds: u64,
    ) -> QidResult<bool>;
    /// Atomically admit a password-login issuance under a rolling owner-wide
    /// budget keyed realm + user + purpose, never the authenticator ID, so one
    /// password success cannot mint independently redeemable per-device rows
    /// beyond the shared budget. Counts every initial/resend send of that key in the window,
    /// including expired, decided, denied, consumed and delivery-failed
    /// (undecided) rows. Requires the bound authenticator to be current.
    /// `true`/`false` and error semantics match `try_issue_push_registration`;
    /// a non-current authenticator is `Conflict`.
    async fn try_issue_push_login(
        &self,
        challenge: &PushLoginChallenge,
        max_issuances: u32,
        window_seconds: u64,
    ) -> QidResult<bool>;
    /// Atomically reserve a send under the initial-send quota and rotate the nonce.
    /// Checks the expected immutable binding, nonce generation and resend history,
    /// plus the separately supplied browser verifier, current enrollment, liveness,
    /// attempts and cooldown (at least one second since the last admitted send).
    /// Trusted time is sampled under durable admission locks. Only the nonce verifier
    /// and resend history change; concurrent attempts are preserved, not overwritten.
    /// Returns the persisted rotated snapshot, or None without mutation on refusal.
    /// Invalid budget parameters are BadRequest; corrupt records fail closed.
    /// Delivery failures after admission are not refunded.
    async fn try_resend_push_login(
        &self,
        expected: &PushLoginChallenge,
        binding_verifier: &str,
        nonce_verifier: &str,
        max_issuances: u32,
        window_seconds: u64,
        cooldown_seconds: u64,
    ) -> QidResult<Option<PushLoginChallenge>>;
    /// Delete at most `limit` expired rows older than the retention horizon and
    /// return the number deleted. Pending registrations require expiry and
    /// `issued_at < now - retention_seconds`; login rows require immutable
    /// `expires_at < now - retention_seconds`. Equality is retained. Never deletes
    /// enrolled or revoked authenticator rows. `limit` must be in 1..=1000
    /// (a hard per-call bound); `now` must fit signed storage and
    /// `retention_seconds` must be positive. Callers pass the largest configured
    /// issuance window, so rows younger than the retention are never deleted.
    /// A future independent worker may schedule periodic calls; scheduling lives
    /// outside qid-storage and qid-worker is untouched by this slice.
    async fn cleanup_expired_push_records(
        &self,
        now: u64,
        limit: u32,
        retention_seconds: u64,
    ) -> QidResult<u64>;
}
