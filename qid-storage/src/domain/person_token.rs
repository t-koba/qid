//! Rules for AAuth person-token consent interactions.
//!
//! Both storage backends load the interaction and its enrollment in their own
//! way; what may happen to a pending interaction is decided here.

use qid_core::{
    QidError, QidResult,
    aauth::{
        AgentEnrollment, PersonTokenConsentDecision, PersonTokenConsentGrant,
        PersonTokenInteraction, PersonTokenInteractionStatus, consent_grant_expiry,
    },
};

/// Reject a decision time the stored representation cannot hold.
pub(crate) fn validate_decision_time(now: u64) -> QidResult<()> {
    if i64::try_from(now).is_err() {
        return Err(QidError::BadRequest {
            message: "invalid aauth person token decision time".into(),
        });
    }
    Ok(())
}

/// A revocation time the stored representation cannot hold.
pub(crate) fn invalid_revocation_time() -> QidError {
    QidError::BadRequest {
        message: "invalid aauth person token revocation time".into(),
    }
}

/// Reject a revocation time the stored representation cannot hold.
pub(crate) fn validate_revocation_time(revoked_at: u64) -> QidResult<()> {
    if i64::try_from(revoked_at).is_err() {
        return Err(invalid_revocation_time());
    }
    Ok(())
}

/// A consent grant revoked before it was granted.
pub(crate) fn invalid_consent_grant_revocation_time() -> QidError {
    QidError::BadRequest {
        message: "invalid aauth person token consent grant revocation time".into(),
    }
}

/// Mark a pending interaction expired at `now`; `false` while it is still live.
pub(crate) fn expire_interaction(
    existing: &mut PersonTokenInteraction,
    now: u64,
) -> QidResult<bool> {
    if existing.expires_at > now {
        return Ok(false);
    }
    existing.status = PersonTokenInteractionStatus::Expired;
    existing.decided_at = Some(now);
    existing.validate().map_err(|_| QidError::Internal {
        message: "invalid stored aauth person token interaction".into(),
    })?;
    Ok(true)
}

/// What a backend looked up about the interaction's agent enrollment.
pub(crate) struct EnrollmentFacts<'a> {
    pub user_id: &'a str,
    pub thumbprint: Option<&'a str>,
    pub created_at: u64,
    pub expires_at: u64,
    pub revoked_at: Option<u64>,
}

impl<'a> EnrollmentFacts<'a> {
    /// Facts of a stored enrollment that still satisfies the current rules.
    /// A record the rules reject can never back an interaction, so it yields
    /// no facts at all.
    pub(crate) fn servable(
        enrollment: &'a AgentEnrollment,
        thumbprint: Option<&'a str>,
    ) -> Option<Self> {
        enrollment.validate().ok()?;
        Some(Self {
            user_id: &enrollment.user_id,
            thumbprint,
            created_at: enrollment.created_at_epoch_seconds,
            expires_at: enrollment.expires_at_epoch_seconds,
            revoked_at: enrollment.revoked_at_epoch_seconds,
        })
    }
}

/// A stored enrollment may back a new interaction only when it still
/// satisfies the current rules and its key is the interaction's key.
pub(crate) fn enrollment_binds_interaction(
    enrollment: Option<&AgentEnrollment>,
    thumbprint: Option<&str>,
    interaction: &PersonTokenInteraction,
) -> bool {
    enrollment.is_some_and(|enrollment| {
        enrollment.validate().is_ok()
            && enrollment.realm_id == interaction.realm_id
            && enrollment.person_server_issuer == interaction.person_server_issuer
            && enrollment.agent_id == interaction.agent_id
            && enrollment.user_id == interaction.user_id
            && thumbprint == Some(interaction.agent_key_thumbprint.as_str())
    })
}

/// A live enrollment bound to the interaction's user and agent key may approve.
pub(crate) fn enrollment_usable(
    enrollment: Option<EnrollmentFacts<'_>>,
    existing: &PersonTokenInteraction,
    now: u64,
) -> bool {
    enrollment.is_some_and(|enrollment| {
        enrollment.user_id == existing.user_id
            && enrollment.thumbprint == Some(existing.agent_key_thumbprint.as_str())
            && enrollment.revoked_at.is_none()
            && enrollment.created_at <= now
            && now < enrollment.expires_at
    })
}

/// The audit action a consent decision records.
pub(crate) fn consent_action(decision: &PersonTokenConsentDecision) -> &'static str {
    match decision {
        PersonTokenConsentDecision::Approve => "aauth.person_token_consent.granted",
        PersonTokenConsentDecision::Deny => "aauth.person_token_consent.denied",
    }
}

/// Apply the decision to the pending interaction and build the grant it creates.
pub(crate) fn apply_consent_decision(
    existing: &mut PersonTokenInteraction,
    decision: PersonTokenConsentDecision,
    now: u64,
    enrollment_expires: u64,
) -> QidResult<Option<PersonTokenConsentGrant>> {
    existing.decided_at = Some(now);
    match decision {
        PersonTokenConsentDecision::Approve => {
            existing.status = PersonTokenInteractionStatus::Approved;
            let grant = PersonTokenConsentGrant {
                realm_id: existing.realm_id.clone(),
                person_server_issuer: existing.person_server_issuer.clone(),
                agent_id: existing.agent_id.clone(),
                agent_key_thumbprint: existing.agent_key_thumbprint.clone(),
                user_id: existing.user_id.clone(),
                resource: existing.resource.clone(),
                granted_at: now,
                expires_at: consent_grant_expiry(now, enrollment_expires),
                revoked_at: None,
            };
            grant.validate()?;
            Ok(Some(grant))
        }
        PersonTokenConsentDecision::Deny => {
            existing.status = PersonTokenInteractionStatus::Denied;
            Ok(None)
        }
    }
}
