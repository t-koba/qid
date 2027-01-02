pub(crate) mod conflict;
pub(crate) mod person_token;
pub(crate) mod resource;

use qid_core::{
    QidError, QidResult,
    aauth::{PersonTokenInteraction, PersonTokenInteractionStatus},
    models::{
        AccessToken, AppCatalogEntry, AuditEvent, AuthorizationCode,
        BackchannelAuthenticationGrant, CiamConsentGrant, CiamIdentityLink,
        DeviceAuthorizationGrant, MarketplaceConnectorType, ParRequest, TokenFamily, User,
    },
};

// Status bits are issuer-local and must never be shared by two credentials.
// All stores allocate within the signed BIGINT range.
pub(crate) fn next_vc_index(requested: Option<u64>, highest: Option<u64>) -> QidResult<u64> {
    if requested.is_some() {
        return Err(QidError::BadRequest {
            message: "VC status list indices are assigned by the repository".into(),
        });
    }
    match highest {
        None => Ok(0),
        Some(n) if n < i64::MAX as u64 => Ok(n + 1),
        Some(_) => Err(QidError::Storage {
            message: "VC status list index exhausted".into(),
        }),
    }
}

impl crate::UserPatch {
    pub(crate) fn apply(self, current: Option<User>) -> QidResult<(User, User)> {
        let before = current.ok_or_else(|| QidError::NotFound {
            resource: "user".into(),
        })?;
        if self.email_verified == Some(true)
            && self
                .email
                .as_ref()
                .and_then(Option::as_deref)
                .is_none_or(|email| email.trim().is_empty())
        {
            return Err(QidError::BadRequest {
                message: "verifying an email requires the address in the same update".into(),
            });
        }
        let mut after = before.clone();
        if let Some(email) = self.email {
            if email != before.email {
                after.email_verified = false;
            }
            after.email = email;
        }
        if let Some(verified) = self.email_verified {
            after.email_verified = verified;
        }
        if let Some(name) = self.display_name {
            after.display_name = Some(name);
        }
        Ok((before, after))
    }
}

pub(crate) struct LoginUpdate {
    pub user: User,
    pub counters_changed: bool,
    pub replacement: Option<qid_core::models::PasswordCredential>,
    pub authenticated: bool,
}

impl crate::PasswordAttempt {
    pub(crate) fn decide(
        self,
        current: Option<&User>,
        credential: Option<&qid_core::models::PasswordCredential>,
    ) -> QidResult<LoginUpdate> {
        let stale = || QidError::Unauthorized {
            message: "invalid credentials".into(),
        };
        let mut user = current
            .filter(|u| {
                u.id == self.selected.id
                    && u.realm_id == self.selected.realm_id
                    && u.email == self.selected.email
                    && credential == self.credential.as_ref()
            })
            .ok_or_else(stale)?
            .clone();
        if user.locked_until.is_some_and(|until| until > self.now) {
            return Err(QidError::TooManyRequests {
                message: "account is temporarily locked".into(),
            });
        }
        let before = (user.failed_login_attempts, user.locked_until);
        // Expired locks begin a fresh run, including when the first check fails.
        if user.locked_until.take().is_some() {
            user.failed_login_attempts = 0;
        }
        let (authenticated, replacement) = match self.outcome {
            crate::PasswordOutcome::Verified { rehash } => {
                let verified = self
                    .credential
                    .filter(|c| c.user_id == user.id)
                    .ok_or_else(stale)?;
                user.failed_login_attempts = 0;
                (
                    true,
                    rehash.map(|hash| qid_core::models::PasswordCredential {
                        user_id: verified.user_id,
                        hash,
                        algorithm: qid_core::config::PASSWORD_HASH_ALGORITHM.into(),
                    }),
                )
            }
            crate::PasswordOutcome::Failed {
                max_attempts,
                lockout_seconds,
            } => {
                user.failed_login_attempts = user.failed_login_attempts.saturating_add(1);
                if user.failed_login_attempts >= max_attempts {
                    user.locked_until = Some(
                        self.now
                            .checked_add(lockout_seconds)
                            .filter(|v| i64::try_from(*v).is_ok())
                            .ok_or_else(|| QidError::Internal {
                                message: "password lockout expiry is not representable".into(),
                            })?,
                    );
                }
                (false, None)
            }
        };
        Ok(LoginUpdate {
            counters_changed: before != (user.failed_login_attempts, user.locked_until),
            user,
            replacement,
            authenticated,
        })
    }
}

/// Audit actions recorded for the CIAM and aauth transitions below.
pub(crate) const CIAM_ATTESTATION_PUT: &str = "ciam.attestation.put";
pub(crate) const CIAM_ATTESTATION_REVOKE: &str = "ciam.attestation.revoke";
pub(crate) const AAUTH_ENROLLMENT_PUT: &str = "aauth.agent_enrollment.put";
pub(crate) const AAUTH_ENROLLMENT_REVOKE: &str = "aauth.agent_enrollment.revoke";
pub(crate) const AAUTH_PERSON_TOKEN_CONSENT_REVOKED: &str = "aauth.person_token_consent.revoked";

/// The audit event of a user-targeted transition must name its actor, the
/// operation (its action) and the account, in the transition's realm. The
/// three validations below differ only in how their refusal reads.
fn validate_user_audit(
    event: &AuditEvent,
    realm: &str,
    user: &str,
    action: &str,
    message: &'static str,
) -> QidResult<()> {
    if event.actor.trim().is_empty()
        || event.realm_id.as_deref() != Some(realm)
        || event.target_type != "user"
        || event.target_id != user
        || event.action != action
    {
        return Err(QidError::BadRequest {
            message: message.into(),
        });
    }
    Ok(())
}

pub(crate) fn validate_attestation_audit(
    event: &AuditEvent,
    realm: &str,
    user: &str,
    action: &str,
) -> QidResult<()> {
    validate_user_audit(
        event,
        realm,
        user,
        action,
        "attestation audit must identify the actor, operation and account in its realm",
    )
}

pub(crate) fn validate_aauth_enrollment_audit(
    event: &AuditEvent,
    realm: &str,
    user: &str,
    action: &str,
) -> QidResult<()> {
    validate_user_audit(
        event,
        realm,
        user,
        action,
        "aauth enrollment audit must identify the actor, operation and account in its realm",
    )
}

pub(crate) fn validate_aauth_person_token_consent_audit(
    event: &AuditEvent,
    realm: &str,
    user: &str,
    action: &str,
) -> QidResult<()> {
    validate_user_audit(
        event,
        realm,
        user,
        action,
        "aauth person token consent audit must identify the actor, operation and account in its realm",
    )
}

pub(crate) fn validate_lockout(user: &User) -> QidResult<()> {
    if user
        .locked_until
        .is_some_and(|until| !timestamp_fits_signed(until))
    {
        return Err(QidError::BadRequest {
            message: "lockout deadline out of range".into(),
        });
    }
    Ok(())
}

pub(crate) fn validate_session_time(value: u64) -> QidResult<()> {
    if !timestamp_fits_signed(value) {
        return Err(QidError::BadRequest {
            message: "session timestamp out of range".into(),
        });
    }
    Ok(())
}

pub(crate) fn validate_session_times(session: &qid_core::models::Session) -> QidResult<()> {
    [
        session.auth_time,
        session.created_at,
        session.idle_expires_at,
        session.absolute_expires_at,
    ]
    .into_iter()
    .try_for_each(validate_session_time)
}

/// The one refusal for creating a session under an id that already exists.
pub fn session_creation_conflict(id: &str) -> QidError {
    QidError::BadRequest {
        message: format!("session {id} already exists"),
    }
}

/// The conflict a rotation reports when the presented refresh token was
/// already consumed.
pub fn refresh_token_consumed(family_id: &str) -> QidError {
    QidError::Conflict {
        message: format!("token family {family_id} refresh token already consumed"),
    }
}

/// Both storage formats must round-trip the same OAuth timestamps.
fn valid_oauth_times(start: u64, expires: u64, auth_time: Option<u64>) -> bool {
    start < expires && timestamp_fits_signed(expires) && auth_time.is_none_or(timestamp_fits_signed)
}

pub(crate) fn validate_access_token_times(token: &AccessToken) -> QidResult<()> {
    if !valid_oauth_times(token.issued_at, token.expires_at, token.auth_time) {
        return Err(QidError::BadRequest {
            message: "invalid access token timestamps".into(),
        });
    }
    Ok(())
}

pub(crate) fn access_family_id(token: &AccessToken) -> QidResult<&str> {
    token
        .family_id
        .as_deref()
        .ok_or_else(|| QidError::BadRequest {
            message: "missing token family ID".into(),
        })
}

pub(crate) fn validate_family_access(family: &TokenFamily, token: &AccessToken) -> QidResult<()> {
    let id = access_family_id(token)?;
    if family.id != id
        || family.realm_id != token.realm_id
        || family.user_id != token.user_id
        || family.client_id != token.client_id
        || family.client_registration_id != token.client_registration_id
    {
        return Err(QidError::NotFound {
            resource: resource::token_family(id),
        });
    }
    if family.revoked {
        return Err(QidError::Conflict {
            message: format!("token family {} is revoked", family.id),
        });
    }
    validate_access_token_times(token)?;
    if token.issued_at < family.issued_at || token.expires_at > family.refresh_expires_at {
        return Err(QidError::BadRequest {
            message: "access token outside family lifetime".into(),
        });
    }
    Ok(())
}

// Resolve ownership before classifying reuse: a mismatch must never revoke
// a different grant. The caller holds the family lock through both writes.
pub(crate) fn validate_token_family_rotation<'a>(
    family: Option<&'a mut TokenFamily>,
    token: &AccessToken,
    expected_refresh_hash: &str,
    new_refresh_hash: &str,
) -> QidResult<&'a mut TokenFamily> {
    let id = access_family_id(token)?;
    let family = family.ok_or_else(|| QidError::NotFound {
        resource: resource::token_family(id),
    })?;
    validate_family_access(family, token)?;
    if family.current_refresh_hash != expected_refresh_hash {
        return Err(refresh_token_consumed(&family.id));
    }
    if new_refresh_hash == expected_refresh_hash {
        return Err(QidError::Conflict {
            message: format!("token family {} refresh hash reuse detected", family.id),
        });
    }
    Ok(family)
}

/// A serialized SCIM mutation may change a resource's attributes but not
/// which resource it is: its ID and its realm stay the ones loaded.
pub fn ensure_scim_mutation_keeps_identity(
    current: (&str, Option<&str>),
    replacement: (&str, Option<&str>),
) -> QidResult<()> {
    if current != replacement {
        return Err(QidError::BadRequest {
            message: "serialized mutation cannot change resource identity".into(),
        });
    }
    Ok(())
}

/// Spending a code or invalidating its registration ends access to its selectors.
pub(crate) fn invalidate_authorization_code(
    code: &mut AuthorizationCode,
) -> (
    Option<qid_core::models::VerifiedClaimsSelector>,
    Option<qid_core::models::VerifiedClaimsSelector>,
) {
    code.used = true;
    (
        code.id_token_verified_claims.take(),
        code.userinfo_verified_claims.take(),
    )
}

pub(crate) fn check_code_spend(code: &AuthorizationCode, now: u64) -> QidResult<()> {
    if code.used {
        return Err(QidError::BadRequest {
            message: "authorization code already used".into(),
        });
    }
    if !code.is_live_at(now) {
        return Err(QidError::Unauthorized {
            message: "invalid code".into(),
        });
    }
    Ok(())
}

/// Fields shared by the device and backchannel grant state machines.
pub(crate) struct GrantState<'a> {
    device: bool,
    user: Option<&'a str>,
    created: u64,
    expires: u64,
    approved: Option<u64>,
    denied: Option<u64>,
    consumed: bool,
    last: Option<u64>,
    interval: u64,
}

macro_rules! grant_state {
    ($grant:ty,$device:literal) => {
        impl<'a> From<&'a $grant> for GrantState<'a> {
            fn from(g: &'a $grant) -> Self {
                Self {
                    device: $device,
                    user: g.user_id.as_deref(),
                    created: g.created_at,
                    expires: g.expires_at,
                    approved: g.approved_at,
                    denied: g.denied_at,
                    consumed: g.consumed,
                    last: g.last_poll_at,
                    interval: g.poll_interval_seconds,
                }
            }
        }
    };
}
grant_state!(DeviceAuthorizationGrant, true);
grant_state!(BackchannelAuthenticationGrant, false);

impl GrantState<'_> {
    pub(crate) fn pending(&self, now: u64) -> bool {
        !self.consumed
            && self.denied.is_none()
            && self.approved.is_none()
            && (!self.device || self.user.is_none())
            && self.created <= now
            && now < self.expires
    }

    pub(crate) fn require_pending(&self, now: u64) -> QidResult<()> {
        if self.pending(now) {
            return Ok(());
        }
        let message = match (self.device, self.denied.is_some()) {
            (true, true) => conflict::device_grant_already_denied(),
            (false, true) => conflict::backchannel_grant_already_denied(),
            (true, false) => conflict::device_grant_already_approved(),
            (false, false) => conflict::backchannel_grant_already_approved(),
        };
        Err(QidError::Conflict { message })
    }

    pub(crate) fn validate(&self) -> QidResult<()> {
        if ![
            Some(self.created),
            Some(self.expires),
            self.approved,
            self.denied,
            self.last,
            Some(self.interval),
        ]
        .into_iter()
        .flatten()
        .all(timestamp_fits_signed)
            || self.interval == 0
        {
            return Err(QidError::BadRequest {
                message: "invalid grant time or interval".into(),
            });
        }
        Ok(())
    }
}

impl crate::GrantKey {
    pub(crate) fn check_redemption(
        &self,
        state: Option<GrantState<'_>>,
        user: &str,
        now: u64,
    ) -> QidResult<()> {
        let consumed = state.as_ref().is_some_and(|s| s.consumed);
        let s = crate::ownership::ensure_consumable(
            state,
            consumed,
            || match self {
                Self::Device(hash) => resource::device_authorization_grant(hash),
                Self::Backchannel(hash) => resource::backchannel_authentication_grant(hash),
            },
            || match self {
                Self::Device(_) => conflict::device_grant_consumed(),
                Self::Backchannel(_) => conflict::backchannel_grant_consumed(),
            },
        )?;
        if now >= s.expires {
            return Err(QidError::Unauthorized {
                message: "expired_token".into(),
            });
        }
        if s.user != Some(user)
            || user.is_empty()
            || s.denied.is_some()
            || !s.approved.is_some_and(|at| s.created <= at && at <= now)
        {
            return Err(QidError::Unauthorized {
                message: "invalid_grant".into(),
            });
        }
        Ok(())
    }
}

pub(crate) fn validate_par(req: &ParRequest) -> QidResult<()> {
    if !timestamp_fits_signed(req.created_at) || !timestamp_fits_signed(req.expires_at) {
        return Err(QidError::BadRequest {
            message: "invalid PAR timestamps".into(),
        });
    }
    Ok(())
}

pub(crate) fn consume_par(current: Option<&mut ParRequest>, uri: &str, now: u64) -> QidResult<()> {
    let used = current.as_ref().is_some_and(|req| req.used);
    let req = crate::ownership::ensure_consumable(
        current,
        used,
        || resource::par_request(uri),
        conflict::par_request_consumed,
    )?;
    if !req.is_live_at(now) {
        return Err(QidError::Unauthorized {
            message: "request_uri expired or not yet valid".into(),
        });
    }
    req.used = true;
    Ok(())
}

pub(crate) fn pending_device<'a>(
    current: Option<&'a DeviceAuthorizationGrant>,
    code: &str,
    now: u64,
) -> QidResult<&'a DeviceAuthorizationGrant> {
    let grant = current
        .filter(|g| g.user_code == code)
        .ok_or_else(|| QidError::NotFound {
            resource: resource::DEVICE_AUTHORIZATION_GRANT.into(),
        })?;
    GrantState::from(grant).require_pending(now)?;
    Ok(grant)
}

pub(crate) fn decide_backchannel(
    current: Option<&mut BackchannelAuthenticationGrant>,
    user: &str,
    now: u64,
    approved: bool,
) -> QidResult<Option<qid_core::models::ClientNotificationToken>> {
    let grant = current.ok_or_else(|| QidError::NotFound {
        resource: "backchannel authentication grant".into(),
    })?;
    GrantState::from(&*grant).require_pending(now)?;
    if user.is_empty() || grant.user_id.as_deref() != Some(user) {
        return Err(QidError::Unauthorized {
            message: "approval subject does not match login_hint".into(),
        });
    }
    grant.approved_at = approved.then_some(now);
    grant.denied_at = (!approved).then_some(now);
    Ok(grant.client_notification_token.take())
}

/// RFC 8628 §3.5: each slow_down adds five seconds for all future polls.
/// A delayed writer must not move the reference point backwards.
pub(crate) fn next_poll(
    last: Option<u64>,
    interval: u64,
    now: u64,
) -> QidResult<(u64, u64, crate::PollOutcome)> {
    if interval == 0 {
        return Err(QidError::Internal {
            message: "zero grant poll interval".into(),
        });
    }
    let early = last.is_some_and(|at| now < at.saturating_add(interval));
    let at = now.max(last.unwrap_or_default());
    let (interval, outcome) = if early {
        (interval.saturating_add(5), crate::PollOutcome::SlowDown)
    } else {
        (interval, crate::PollOutcome::Pending)
    };
    if !timestamp_fits_signed(at) || !timestamp_fits_signed(interval) {
        return Err(QidError::Internal {
            message: "invalid grant polling time or interval".into(),
        });
    }
    Ok((at, interval, outcome))
}

pub fn auth_code_owner_matches(cur: &AuthorizationCode, exp: &AuthorizationCode) -> bool {
    cur.realm_id == exp.realm_id
        && cur.client_id == exp.client_id
        && cur.client_registration_id == exp.client_registration_id
        && cur.user_id == exp.user_id
}

/// Validate consent grant state validity (must not be revoked when storing).
pub(crate) fn validate_ciam_consent_grant_state(grant: &CiamConsentGrant) -> QidResult<()> {
    grant.validate()?;
    if grant.revoked {
        return Err(QidError::BadRequest {
            message: format!("consent grant {} is already revoked", grant.id),
        });
    }
    Ok(())
}

/// Validate identity link state transitions.
///
/// Existing IDs retain their owner and identity key, and cannot revert to unverified.
pub fn validate_ciam_identity_link_state(
    link: &CiamIdentityLink,
    existing: Option<&CiamIdentityLink>,
) -> QidResult<()> {
    if let Some(ex) = existing
        && (ex.realm_id != link.realm_id
            || ex.user_id != link.user_id
            || ex.provider != link.provider
            || ex.external_subject != link.external_subject)
    {
        return Err(QidError::Conflict {
            message: format!(
                "CIAM identity link {} has another owner or identity key",
                link.id
            ),
        });
    }
    if let Some(ex) = existing
        && ex.verified
        && !link.verified
    {
        return Err(QidError::BadRequest {
            message: format!(
                "identity link {} cannot be reverted from verified to unverified",
                link.id
            ),
        });
    }
    Ok(())
}

/// A verified link may not claim a subject another verified link already holds.
pub fn ciam_identity_link_subject_taken() -> QidError {
    QidError::BadRequest {
        message: "CIAM identity link external subject is already linked".to_string(),
    }
}

pub(crate) fn validate_ciam_identity_link_owner(
    link: &CiamIdentityLink,
    user_realm: Option<&str>,
) -> QidResult<()> {
    let Some(user_realm) = user_realm else {
        return Err(QidError::BadRequest {
            message: "CIAM identity link user does not exist".into(),
        });
    };
    if user_realm != link.realm_id {
        return Err(QidError::BadRequest {
            message: "CIAM identity link user belongs to another realm".into(),
        });
    }
    Ok(())
}

pub(crate) fn validate_federated_provisioning(
    user: &User,
    link: &CiamIdentityLink,
    audits: [&AuditEvent; 2],
) -> QidResult<()> {
    if link.user_id != user.id || link.realm_id != user.realm_id || !link.verified {
        return Err(QidError::BadRequest {
            message:
                "federated provisioning requires a verified link to the new user in the same realm"
                    .into(),
        });
    }
    if audits[0].action != "federation.jit_account_created"
        || audits[1].action != "federation.ciam_identity_link_stored"
        || audits.iter().any(|event| {
            event.realm_id.as_deref() != Some(user.realm_id.as_str())
                || event.target_type != "ciam_identity"
                || event.target_id != user.id
        })
    {
        return Err(QidError::BadRequest {
            message: "federated provisioning requires ordered success audits for the new identity in its realm".into(),
        });
    }
    Ok(())
}

/// A cleanup bound must fit signed storage and stay within the scan limit.
/// Returns whether the limit admits any work; zero is valid and deletes nothing.
pub(crate) fn validate_cleanup_bound(now: u64, limit: u32) -> QidResult<bool> {
    const MAX_CLEANUP_LIMIT: u32 = 1000;
    if i64::try_from(now).is_err() || limit > MAX_CLEANUP_LIMIT {
        return Err(QidError::BadRequest {
            message: "invalid expiry cleanup bound".into(),
        });
    }
    Ok(limit > 0)
}

/// Replay-signature times are stored as signed seconds.
pub(crate) fn validate_replay_signature_time(expires_at: u64, now: u64) -> QidResult<()> {
    if i64::try_from(expires_at).is_err() || i64::try_from(now).is_err() {
        return Err(QidError::BadRequest {
            message: "invalid aauth replay signature time".into(),
        });
    }
    Ok(())
}

/// A later admission may already have retired evidence needed at an earlier
/// instant. Never move the accounting clock backwards, even with spare quota.
pub(crate) fn issuance_allowed(count: i64, latest: i64, now: u64, maximum: u32) -> bool {
    count < i64::from(maximum) && (0..=now as i64).contains(&latest)
}

/// Shared bounds keep file and SQL accounting identical, without integer wrapping.
pub(crate) fn password_reset_window_start(
    token: &qid_core::models::PasswordResetToken,
    max_issuances: u32,
    window_seconds: u64,
) -> QidResult<u64> {
    token.validate()?;
    if max_issuances == 0 || window_seconds == 0 {
        return Err(QidError::BadRequest {
            message: "invalid password reset issuance budget".into(),
        });
    }
    Ok(token
        .created_at_epoch_seconds
        .saturating_sub(window_seconds - 1))
}

/// Shared rolling-window admission for delivered challenges. Email login and SMS
/// recovery require distinct browser/token digest pairs; verification uses a single digest.
pub(crate) fn delivery_challenge_window_start(
    challenge: &qid_core::models::CiamVerificationChallengeRecord,
    max_issuances: u32,
    window_seconds: u64,
) -> QidResult<u64> {
    challenge.validate()?;
    let magic_link = challenge.purpose == "email_magic_link";
    let sms = challenge.purpose == "sms_recovery";
    if !(sms && challenge.channel == "phone" || !sms && challenge.channel == "email")
        || (!sms && !magic_link && challenge.purpose != "email_verification")
        || ((magic_link || sms)
            != delivery_proof(&challenge.code_hash, if sms { "sr1:" } else { "ml2:" }).is_some())
        || challenge.attempt_count != 0
        || challenge.consumed_at_epoch_seconds.is_some()
        || max_issuances == 0
        || window_seconds == 0
        || i64::try_from(challenge.created_at_epoch_seconds).is_err()
        || i64::try_from(challenge.expires_at_epoch_seconds).is_err()
    {
        return Err(QidError::BadRequest {
            message: "invalid delivery challenge, issuance budget or timestamp".into(),
        });
    }
    Ok(challenge
        .created_at_epoch_seconds
        .saturating_sub(window_seconds - 1))
}

/// Strict versioned delivered-secret proof encoding in the existing code_hash column.
/// Old combined digests and malformed proofs fail closed without spending attempts.
fn delivery_proof<'a>(value: &'a str, prefix: &str) -> Option<(&'a str, &'a str)> {
    let (binding, token) = value.strip_prefix(prefix)?.split_once(':')?;
    let digest = |v: &str| {
        v.len() == 64
            && v.bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    };
    (digest(binding) && digest(token)).then_some((binding, token))
}

/// None means no binding authority (no attempt); Some is the token comparison.
pub(crate) fn delivery_token_matches(stored: &str, candidate: &str, purpose: &str) -> Option<bool> {
    let prefix = match purpose {
        "email_magic_link" => "ml2:",
        "sms_recovery" => "sr1:",
        _ => return None,
    };
    let (binding, token) = delivery_proof(stored, prefix)?;
    let (candidate_binding, candidate_token) = delivery_proof(candidate, prefix)?;
    if !qid_core::util::constant_time_eq(binding.as_bytes(), candidate_binding.as_bytes()) {
        return None;
    }
    Some(qid_core::util::constant_time_eq(
        token.as_bytes(),
        candidate_token.as_bytes(),
    ))
}

/// The channel a redeemable delivered-secret purpose uses; `None` when the
/// purpose cannot be redeemed.
pub(crate) fn delivery_channel(purpose: &str) -> Option<&'static str> {
    match purpose {
        "email_magic_link" => Some("email"),
        "sms_recovery" => Some("phone"),
        _ => None,
    }
}

/// SMS recovery is attemptable only strictly before its deadline.
pub(crate) fn delivery_is_sms(purpose: &str) -> bool {
    purpose == "sms_recovery"
}

/// Only magic links require the account's address to be verified when a
/// challenge is issued; email verification requires it unverified, and SMS
/// ignores it.
pub(crate) fn delivery_issue_requires_verified_email(purpose: &str) -> bool {
    purpose == "email_magic_link"
}

/// A delivery challenge must match the user's current realm and destination;
/// email purposes also require the verification state appropriate to the flow.
pub(crate) fn delivery_issue_owner_matches(
    challenge: &qid_core::models::CiamVerificationChallengeRecord,
    owner_realm_id: &str,
    owner_email: Option<&str>,
    owner_email_verified: bool,
) -> bool {
    owner_realm_id == challenge.realm_id.as_str()
        && (delivery_is_sms(&challenge.purpose)
            || owner_email == Some(challenge.address.as_str())
                && owner_email_verified
                    == delivery_issue_requires_verified_email(&challenge.purpose))
}

/// A delivered-secret attempt time must fit the stored signed timestamp.
pub(crate) fn delivery_attempt_time(attempted_at: u64) -> Option<i64> {
    i64::try_from(attempted_at).ok()
}

/// Global audit retention is separate from every realm, including `__global__`.
pub(crate) fn audit_retention_stream_id(realm_id: Option<&str>) -> String {
    realm_id.map_or_else(|| "global".into(), |id| format!("realm:{id}"))
}

pub(crate) fn validate_authorization_code(code: &AuthorizationCode) -> QidResult<()> {
    let valid_redemption = match &code.redemption {
        None => true,
        Some(qid_core::models::AuthorizationCodeRedemption::Pending { .. }) => code.used,
        Some(qid_core::models::AuthorizationCodeRedemption::TokenFamily { id }) => {
            code.used && !id.is_empty()
        }
        Some(qid_core::models::AuthorizationCodeRedemption::AccessToken { jti }) => {
            code.used && !jti.is_empty()
        }
    };
    if !valid_oauth_times(code.created_at, code.expires_at, code.auth_time)
        || !valid_redemption
        || (code.used
            && (code.id_token_verified_claims.is_some() || code.userinfo_verified_claims.is_some()))
    {
        return Err(QidError::Storage {
            message: "invalid authorization code lifetime or selectors".into(),
        });
    }
    Ok(())
}

pub(crate) fn validate_token_family(family: &TokenFamily) -> QidResult<()> {
    if !valid_oauth_times(
        family.issued_at,
        family.refresh_expires_at,
        family.auth_time,
    ) || (family.revoked && family.userinfo_verified_claims.is_some())
    {
        return Err(QidError::Storage {
            message: "invalid token family lifetime or selector".into(),
        });
    }
    Ok(())
}

pub(crate) fn validate_iga_access_request_status(status: &str) -> QidResult<()> {
    match status {
        "auto_approved" | "approval_required" | "approved" | "rejected" => Ok(()),
        _ => Err(qid_core::error::QidError::BadRequest {
            message: "IGA access request status is not supported".to_string(),
        }),
    }
}

/// A tenant-scoped record may only be stored in a realm of its own tenant.
pub(crate) fn validate_realm_placement(
    realm_tenant: Option<&str>,
    tenant_id: &str,
    subject: &str,
) -> QidResult<()> {
    let Some(realm_tenant) = realm_tenant else {
        return Err(QidError::Storage {
            message: format!("{subject} realm does not exist"),
        });
    };
    if realm_tenant != tenant_id {
        return Err(QidError::Storage {
            message: format!("{subject} realm belongs to another tenant"),
        });
    }
    Ok(())
}

/// Check every realm a delegated tenant admin may act in belongs to its tenant.
///
/// Each backend supplies the tenant that owns each allowed realm, or `None`
/// when the realm is unknown; the rule and its errors live here.
pub(crate) fn validate_delegated_admin_realms<'a>(
    tenant_id: &str,
    realm_tenants: impl IntoIterator<Item = Option<&'a str>>,
) -> QidResult<()> {
    for realm_tenant in realm_tenants {
        match realm_tenant {
            Some(owner) if owner == tenant_id => {}
            Some(_) => {
                return Err(QidError::BadRequest {
                    message: "delegated tenant admin realm belongs to another tenant".into(),
                });
            }
            None => {
                return Err(QidError::BadRequest {
                    message: "delegated tenant admin realm does not exist".into(),
                });
            }
        }
    }
    Ok(())
}

/// What a backend looks up before an app catalog entry is stored.
pub(crate) struct AppCatalogFacts<'a> {
    /// Tenant owning the entry's realm, or `None` when the realm is unknown.
    pub realm_tenant: Option<&'a str>,
    pub oidc_client_exists: bool,
    pub connector: Option<AppCatalogConnectorFacts<'a>>,
}

pub(crate) struct AppCatalogConnectorFacts<'a> {
    pub tenant_id: &'a str,
    pub connector_type: MarketplaceConnectorType,
    pub saml_entity_id: Option<&'a str>,
}

/// Whether an instant can be stored as a signed timestamp.
pub(crate) fn timestamp_fits_signed(value: u64) -> bool {
    i64::try_from(value).is_ok()
}

/// The refusal when an app catalog entry still points at a marketplace connector.
pub(crate) fn marketplace_connector_referenced() -> QidError {
    QidError::Storage {
        message: "marketplace connector is referenced by app catalog entries".to_string(),
    }
}

pub(crate) fn validate_app_catalog_entry(
    entry: &AppCatalogEntry,
    facts: AppCatalogFacts<'_>,
) -> QidResult<()> {
    entry.validate()?;
    validate_realm_placement(facts.realm_tenant, &entry.tenant_id, "app catalog")?;
    if entry.oidc_client_id.is_some() && !facts.oidc_client_exists {
        return Err(QidError::Storage {
            message: "app catalog OIDC client does not exist in realm".to_string(),
        });
    }
    if entry.marketplace_connector_id.is_some() {
        let Some(connector) = facts.connector else {
            return Err(QidError::Storage {
                message: "app catalog marketplace connector does not exist".to_string(),
            });
        };
        if connector.tenant_id != entry.tenant_id {
            return Err(QidError::Storage {
                message: "app catalog marketplace connector belongs to another tenant".to_string(),
            });
        }
        if let Some(saml_entity_id) = &entry.saml_entity_id {
            if connector.connector_type != MarketplaceConnectorType::Saml {
                return Err(QidError::Storage {
                    message: "app catalog SAML entry must reference a SAML marketplace connector"
                        .to_string(),
                });
            }
            if connector.saml_entity_id != Some(saml_entity_id.as_str()) {
                return Err(QidError::Storage {
                    message: "app catalog SAML connector entity_id does not match".to_string(),
                });
            }
        }
    }
    Ok(())
}

/// Only a pending person-token interaction may be put; a decided or expired
/// one is a bad request.
pub(crate) fn validate_pending_person_token_interaction(
    interaction: &PersonTokenInteraction,
) -> QidResult<()> {
    interaction.validate()?;
    if interaction.status != PersonTokenInteractionStatus::Pending {
        return Err(QidError::BadRequest {
            message: "aauth person token interaction must be pending".into(),
        });
    }
    Ok(())
}

#[test]
fn exhausted_vc_status_list_never_wraps_to_an_existing_bit() {
    assert!(next_vc_index(None, Some(i64::MAX as u64)).is_err());
}
