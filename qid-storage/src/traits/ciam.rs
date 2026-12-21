//! CIAM repository trait.

use async_trait::async_trait;
use qid_core::{error::QidResult, models::*, tenant::RealmId};

#[async_trait]
pub trait CiamRepository: Send + Sync + 'static {
    /// Replace the entire snapshot for an existing account. The trusted caller
    /// verifies proofing evidence and supplies the current epoch second.
    async fn put_ciam_attestation(
        &self,
        snapshot: &qid_core::identity_assurance::Attestation,
        now: u64,
        audit: &AuditEvent,
    ) -> QidResult<()>;
    /// A current snapshot is not itself permission to release claims.
    async fn current_ciam_attestation(
        &self,
        realm: &qid_core::tenant::RealmId,
        user: &str,
        now: u64,
    ) -> QidResult<Option<qid_core::identity_assurance::Attestation>>;
    async fn revoke_ciam_attestation(
        &self,
        realm: &qid_core::tenant::RealmId,
        user: &str,
        audit: &AuditEvent,
    ) -> QidResult<()>;
    async fn cleanup_expired_ciam_attestations(&self, now: u64, limit: u32) -> QidResult<u64>;

    /// Insert or replace the agent enrollment for an existing account in the
    /// exact realm. The trusted caller verifies enrollment evidence and
    /// supplies the audit event. The write commits atomically with the audit.
    async fn put_aauth_agent_enrollment(
        &self,
        enrollment: &qid_core::aauth::AgentEnrollment,
        audit: &AuditEvent,
    ) -> QidResult<()>;
    /// Return the enrollment for the exact (realm, issuer, agent) binding,
    /// including revocation state. The caller decides usability.
    async fn aauth_agent_enrollment(
        &self,
        realm: &qid_core::tenant::RealmId,
        issuer: &str,
        agent_id: &str,
    ) -> QidResult<Option<qid_core::aauth::AgentEnrollment>>;
    /// Return the enrollment whose public key has the given RFC 7638
    /// thumbprint under the exact (realm, issuer) binding, including
    /// revocation state. When several agents share key material the smallest
    /// `agent_id` wins so file and SQL backends agree. The caller decides
    /// usability.
    ///
    /// SQL rows written before the thumbprint column existed carry NULL.
    /// Startup migration backfills every pending row across all bindings,
    /// so steady-state lookup never pages. Lookup still repairs one bounded
    /// page of 1000 pending rows on a miss; when that page is full and more
    /// pending rows remain for the binding it returns a transient storage
    /// error (`aauth enrollment thumbprint repair incomplete`) instead of
    /// `None`, and the caller retries after the backfill or the next repair
    /// pass. When no pending rows remain it re-runs the indexed lookup once,
    /// so a concurrent backfill that thumbprinted the match between the
    /// first lookup and the legacy page cannot turn a hit into a miss.
    /// The file backend derives the same lookup on load, excluding rows
    /// that fail current enrollment validation: such legacy rows stay
    /// persisted and listable/revocable but never authenticate.
    async fn aauth_agent_enrollment_by_thumbprint(
        &self,
        realm: &qid_core::tenant::RealmId,
        issuer: &str,
        thumbprint: &str,
    ) -> QidResult<Option<qid_core::aauth::AgentEnrollment>>;
    /// List one user's enrollments under an issuer in deterministic
    /// `agent_id` order.
    async fn list_aauth_agent_enrollments(
        &self,
        realm: &qid_core::tenant::RealmId,
        issuer: &str,
        user_id: &str,
    ) -> QidResult<Vec<qid_core::aauth::AgentEnrollment>>;
    /// List every enrollment under an issuer in deterministic
    /// `(user_id, agent_id)` order, including revoked rows and legacy rows
    /// failing current validation (admin-visible; never use this for
    /// authentication, use the thumbprint lookup instead).
    async fn list_aauth_agent_enrollments_by_issuer(
        &self,
        realm: &qid_core::tenant::RealmId,
        issuer: &str,
    ) -> QidResult<Vec<qid_core::aauth::AgentEnrollment>>;
    /// Record revocation for an existing enrollment and return true.
    /// Revoking an already-revoked enrollment keeps the earlier timestamp
    /// and returns true. An unknown binding is a silent `Ok(false)` no-op
    /// that still records the audit. The write commits atomically with the
    /// audit.
    async fn revoke_aauth_agent_enrollment(
        &self,
        realm: &qid_core::tenant::RealmId,
        issuer: &str,
        agent_id: &str,
        revoked_at_epoch_seconds: u64,
        audit: &AuditEvent,
    ) -> QidResult<bool>;
    /// Delete expired enrollments (`expires_at <= now`, revoked or not) in
    /// expiry order, up to `limit` rows. Unaudited worker cleanup.
    async fn delete_expired_aauth_agent_enrollments(&self, now: u64, limit: u32) -> QidResult<u64>;

    /// Store a pending person-token consent interaction for the exact bound
    /// account and enrolled agent key. Duplicate interaction IDs or code
    /// hashes conflict; existing pending interactions for the same
    /// (realm, issuer, agent, key thumbprint, user, resource) tuple are
    /// atomically superseded.
    async fn put_aauth_person_token_interaction(
        &self,
        interaction: &qid_core::aauth::PersonTokenInteraction,
    ) -> QidResult<()>;
    /// Return the interaction for the exact (realm, issuer, interaction) binding.
    async fn aauth_person_token_interaction_by_id(
        &self,
        realm: &RealmId,
        issuer: &str,
        id: &str,
    ) -> QidResult<Option<qid_core::aauth::PersonTokenInteraction>>;
    /// Return the interaction for the exact (realm, issuer, code hash) binding.
    async fn aauth_person_token_interaction_by_code_hash(
        &self,
        realm: &RealmId,
        issuer: &str,
        code_hash: &str,
    ) -> QidResult<Option<qid_core::aauth::PersonTokenInteraction>>;
    /// Atomically decide the pending interaction for its code hash. See the
    /// method docs in `qid-core` for the `NotFound`/`UserMismatch`/`Unavailable`
    /// precedence and the no-audit expiry path.
    #[allow(clippy::too_many_arguments)]
    async fn decide_aauth_person_token_interaction(
        &self,
        realm: &RealmId,
        issuer: &str,
        code_hash: &str,
        expected_user: &str,
        decision: qid_core::aauth::PersonTokenConsentDecision,
        now: u64,
        audit: &AuditEvent,
    ) -> QidResult<qid_core::aauth::PersonTokenConsentDecisionOutcome>;
    /// Return the active grant for the exact consent tuple, if any.
    #[allow(clippy::too_many_arguments)]
    async fn aauth_person_token_consent_grant(
        &self,
        realm: &RealmId,
        issuer: &str,
        agent_id: &str,
        agent_key_thumbprint: &str,
        user_id: &str,
        resource: &str,
        now: u64,
    ) -> QidResult<Option<qid_core::aauth::PersonTokenConsentGrant>>;
    /// List one user's grants under an issuer in deterministic
    /// `agent_id`/`resource`/`thumbprint` order, including revoked and expired rows.
    async fn list_aauth_person_token_consent_grants(
        &self,
        realm: &RealmId,
        issuer: &str,
        user_id: &str,
    ) -> QidResult<Vec<qid_core::aauth::PersonTokenConsentGrant>>;
    /// Record revocation for an existing grant and return true. Revoking an
    /// already-revoked grant keeps the earlier timestamp and returns true. An
    /// unknown grant is a silent `Ok(false)` that still records the audit.
    /// The write commits atomically with the audit.
    #[allow(clippy::too_many_arguments)]
    async fn revoke_aauth_person_token_consent_grant(
        &self,
        realm: &RealmId,
        issuer: &str,
        agent_id: &str,
        agent_key_thumbprint: &str,
        user_id: &str,
        resource: &str,
        revoked_at: u64,
        audit: &AuditEvent,
    ) -> QidResult<bool>;
    /// Delete expired interactions (`expires_at <= now`, any status) and expired
    /// grants (`expires_at <= now`, revoked or not) in expiry order, up to
    /// `limit` rows in total (`0` deletes nothing). Unaudited worker cleanup.
    async fn cleanup_expired_aauth_person_token_records(
        &self,
        now: u64,
        limit: u32,
    ) -> QidResult<u64>;
    /// Atomically record one observed agent signature for replay protection
    /// and report whether it is fresh. The key is the exact
    /// (realm, person-server issuer, key thumbprint, SHA-256 of the raw
    /// signature bytes) tuple; distinct requests carry distinct signatures
    /// while a replayed capture is byte-identical, so only true replays
    /// collide. Insert-if-absent is atomic across handles sharing the store:
    /// `Ok(true)` means newly recorded (accept the request), `Ok(false)`
    /// means already present (reject the request as a replay). Rows with
    /// `expires_at < now` are pruned opportunistically in the same call, so
    /// expired state stays bounded without a separate schedule. Storage
    /// errors propagate; callers fail closed on any error.
    async fn record_aauth_replay_signature(
        &self,
        realm_id: &str,
        issuer: &str,
        thumbprint: &str,
        signature_digest: &[u8; 32],
        expires_at: u64,
        now: u64,
    ) -> QidResult<bool>;

    /// Store a CIAM consent grant.
    ///
    /// Grant IDs are global: an existing ID is bound to its incumbent owner
    /// tuple `(realm_id, user_id, client_id)`. A store with the same ID but a
    /// different owner tuple fails with [`qid_core::error::QidError::Conflict`]
    /// and leaves the incumbent unchanged. Same-owner stores upsert.
    async fn store_ciam_consent_grant(&self, grant: &CiamConsentGrant) -> QidResult<()>;
    async fn list_ciam_consent_grants(
        &self,
        realm_id: &RealmId,
        user_id: &str,
        client_id: Option<&str>,
    ) -> QidResult<Vec<CiamConsentGrant>>;
    /// Revoke a CIAM consent grant by record ID.
    ///
    /// Unknown IDs are a silent `Ok` no-op that creates nothing; an existing
    /// grant becomes `revoked = true` and stays revoked on repeat.
    async fn revoke_ciam_consent_grant(&self, id: &str, revoked_at: u64) -> QidResult<()>;
    /// Store a single-use verification challenge with an immutable global ID.
    /// Reusing an ID returns `Conflict` and leaves the original challenge, including
    /// its consumption state, unchanged.
    async fn store_ciam_verification_challenge(
        &self,
        challenge: &CiamVerificationChallengeRecord,
    ) -> QidResult<()>;
    /// Read a verification challenge only within its owning realm.
    async fn get_ciam_verification_challenge(
        &self,
        realm_id: &RealmId,
        id: &str,
    ) -> QidResult<Option<CiamVerificationChallengeRecord>>;
    /// Atomically records an attempt against the exact challenge snapshot read by the caller.
    /// Active attempts increment the persisted count; a verified attempt consumes the challenge.
    /// Expired, consumed, stale or exhausted rows conflict; unknown/foreign IDs are `NotFound`.
    async fn attempt_ciam_verification_challenge(
        &self,
        realm_id: &RealmId,
        id: &str,
        expected_code_hash: &str,
        verified: bool,
        attempted_at: u64,
        max_attempts: u32,
    ) -> QidResult<()>;
    /// Atomically confirm email ownership and consume its challenge. Returns false
    /// for unavailable/foreign/expired (including equality)/stale-email challenges.
    /// Active mismatches increment the durable bounded counter and return false.
    /// Success increments once, consumes once and verifies only the bound current
    /// email of this realm/user, in the same lock/transaction. Candidate hashes
    /// are compared in constant time, never using caller-supplied verified flags.
    async fn confirm_ciam_email_verification(
        &self,
        realm_id: &RealmId,
        id: &str,
        user_id: &str,
        candidate_hash: &str,
        attempted_at: u64,
        max_attempts: u32,
    ) -> QidResult<bool>;
    /// Atomically admit a fresh email challenge under a rolling
    /// per-(realm,user,purpose) budget. Count all records of that purpose created
    /// at or after `created_at.saturating_sub(window_seconds - 1)`, including
    /// consumed, expired, failed-delivery and newer records (clock rollback).
    /// Server-authored creation/expiry must fit i64; max_issuances must be positive
    /// and window_seconds must be positive, as for password-reset admission.
    /// `email_magic_link` needs the digest-pair proof and verified email;
    /// `email_verification` forbids the proof and needs the same email unverified.
    /// False without writing on suppression/ineligibility; duplicates are Conflict.
    /// Fresh attempts are zero, unconsumed; persistence errors are errors.
    async fn try_issue_email_challenge(
        &self,
        challenge: &CiamVerificationChallengeRecord,
        max_issuances: u32,
        window_seconds: u64,
    ) -> QidResult<bool> {
        if challenge.channel != "email" {
            return Err(qid_core::error::QidError::BadRequest {
                message: "expected email challenge".into(),
            });
        }
        self.try_issue_delivery_challenge(challenge, max_issuances, window_seconds)
            .await
    }
    /// Atomic budgeted admission for email verification, email login or SMS recovery.
    /// SMS destinations must be operator-enrolled and checked by the caller.
    async fn try_issue_delivery_challenge(
        &self,
        challenge: &CiamVerificationChallengeRecord,
        max_issuances: u32,
        window_seconds: u64,
    ) -> QidResult<bool>;
    /// Redeem only an email/email_magic_link challenge bound to its current
    /// realm/user's exact stored email and email_verified=true. The candidate
    /// hash is `ml2:<binding digest>:<token digest>` (two lowercase SHA-256 hex
    /// digests, separately domain-separated and bound to challenge identity by
    /// the caller). Compare binding first under the same lock/transaction:
    /// missing, malformed, legacy or wrong binding proofs never write or spend
    /// attempts. Only a matching binding permits a token comparison and durable
    /// increment, whether the token matches or not.
    /// Active means unconsumed, created_at <= attempted_at <= expires_at
    /// (inclusive expiry, matching email verification), and attempts < max_attempts.
    /// The caller supplies server time/policy, never a verified flag. Hashes are
    /// compared in constant time. Success increments once and consumes once;
    /// return the bound User only after durable commit. Unavailable, foreign,
    /// stale-email, unverified, expired or exhausted challenges return None
    /// without writing. Storage errors never authenticate.
    async fn redeem_email_magic_link_challenge(
        &self,
        realm_id: &RealmId,
        id: &str,
        candidate_hash: &str,
        attempted_at: u64,
        max_attempts: u32,
    ) -> QidResult<Option<User>> {
        self.redeem_delivery_challenge(
            realm_id,
            id,
            candidate_hash,
            attempted_at,
            max_attempts,
            "email_magic_link",
        )
        .await
    }
    /// Same durable browser-first one-use semantics as email login. Only
    /// email_magic_link and sms_recovery purposes are accepted. The caller checks
    /// the current operator-enrolled SMS destination and requested owner before hashing.
    async fn redeem_delivery_challenge(
        &self,
        realm_id: &RealmId,
        id: &str,
        candidate_hash: &str,
        attempted_at: u64,
        max_attempts: u32,
        purpose: &str,
    ) -> QidResult<Option<User>>;
    /// Atomically create a user, its verified federation link and the two success audits,
    /// appending the account-created audit before the link-stored audit in the user's realm.
    /// The caller must validate provider proof; storage enforces user and link ownership.
    async fn provision_federated_identity(
        &self,
        user: &User,
        link: &CiamIdentityLink,
        account_created_audit: &AuditEvent,
        link_stored_audit: &AuditEvent,
    ) -> QidResult<()>;
    /// Trusted federation callers must validate provider proof before storing verified links.
    /// Session-only API callers cannot create or update links, regardless of verified status.
    /// External subjects are unique per realm/provider among verified links only;
    /// legacy unverified rows do not reserve a subject or prevent a trusted mapping.
    /// Store a link, atomically binding its global ID to its realm, user, provider and
    /// external subject. Reuse with another owner or identity key returns Conflict.
    /// Same-owner profile/contact updates are allowed; verified cannot revert to false.
    /// Rejected updates leave the incumbent unchanged.
    async fn store_ciam_identity_link(&self, link: &CiamIdentityLink) -> QidResult<()>;
    async fn list_ciam_identity_links(
        &self,
        realm_id: &RealmId,
        user_id: &str,
    ) -> QidResult<Vec<CiamIdentityLink>>;
    async fn get_ciam_identity_link(
        &self,
        realm_id: &RealmId,
        id: &str,
    ) -> QidResult<Option<CiamIdentityLink>>;
    /// Resolve only verified links for authentication; ignore legacy unverified rows.
    async fn get_ciam_identity_link_by_external_subject(
        &self,
        realm_id: &RealmId,
        provider: &str,
        external_subject: &str,
    ) -> QidResult<Option<CiamIdentityLink>>;
    async fn delete_ciam_identity_link(&self, realm_id: &RealmId, id: &str) -> QidResult<()>;
    /// Store a single-use password-reset token with an immutable global ID.
    /// Reusing an ID returns `Conflict` and leaves the original token, including
    /// its consumption state, unchanged.
    async fn store_password_reset_token(&self, token: &PasswordResetToken) -> QidResult<()>;
    /// Atomically insert under a rolling per-(realm,user) issuance budget.
    /// `true` means inserted; `false` means suppressed with no write. Duplicate
    /// IDs and storage errors are errors, never suppression. Count every record
    /// (including consumed/expired/failed delivery) created at or after created-window+1. Newer records also count if
    /// requests arrive out of order or server time moves backwards.
    /// The caller must supply server-authored creation time and policy.
    async fn try_issue_password_reset_token(
        &self,
        token: &PasswordResetToken,
        max_issuances: u32,
        window_seconds: u64,
    ) -> QidResult<bool>;
    async fn get_password_reset_token(&self, id: &str) -> QidResult<Option<PasswordResetToken>>;
    /// Atomically consume a single-use token.
    /// Unknown IDs return `NotFound`; repeated consumption returns `Conflict`.
    /// Rejected calls leave the token unchanged.
    async fn consume_password_reset_token(&self, id: &str, consumed_at: u64) -> QidResult<()>;
    /// Validate an unused, unexpired, owner/device/hash-bound reset token and
    /// replace its owner's credential in the same atomic storage operation.
    /// `token_hash` is the digest of the presented token, never the raw secret.
    /// Expiry is inclusive: a token is valid at its expiry second.
    async fn replace_password_with_reset_token(
        &self,
        id: &str,
        realm_id: &RealmId,
        token_hash: &str,
        device_id: Option<&str>,
        credential: &PasswordCredential,
        consumed_at: u64,
    ) -> QidResult<()>;

    async fn get_ciam_progressive_profile(
        &self,
        realm_id: &RealmId,
        user_id: &str,
    ) -> QidResult<Option<CiamProgressiveProfile>>;
    async fn store_ciam_progressive_profile(
        &self,
        profile: &CiamProgressiveProfile,
    ) -> QidResult<()>;
    async fn delete_ciam_progressive_profile(
        &self,
        realm_id: &RealmId,
        user_id: &str,
    ) -> QidResult<()>;
    async fn list_ciam_passwordless_migrations(
        &self,
        realm_id: &RealmId,
    ) -> QidResult<Vec<CiamProgressiveProfile>>;
}
