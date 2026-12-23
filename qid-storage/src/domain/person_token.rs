//! Rules for AAuth person-token consent interactions.
//!
//! Both storage backends load the interaction and its enrollment in their own
//! way; what may happen to a pending interaction is decided here.

use qid_core::{
    QidError, QidResult,
    aauth::{
        PersonTokenConsentDecision, PersonTokenConsentGrant, PersonTokenInteraction,
        PersonTokenInteractionStatus, consent_grant_expiry,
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
