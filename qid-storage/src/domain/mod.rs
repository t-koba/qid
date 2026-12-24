pub(crate) mod conflict;
pub(crate) mod person_token;
pub(crate) mod resource;

use qid_core::{
    QidError, QidResult,
    aauth::{PersonTokenInteraction, PersonTokenInteractionStatus},
    models::{
        AppCatalogEntry, AuditEvent, AuthorizationCode, BackchannelAuthenticationGrant,
        CiamConsentGrant, CiamIdentityLink, CiamVerificationChallengeRecord,
        DeviceAuthorizationGrant, MarketplaceConnectorType, TokenFamily, User,
    },
};

/// Whether a token family belongs to a realm listing, optionally narrowed
/// to one user and/or client. The SQL backend expresses the same
/// membership in its WHERE clause.
pub(crate) fn token_family_listed(
    family: &TokenFamily,
    realm_id: &str,
    user_id: Option<&str>,
    client_id: Option<&str>,
) -> bool {
    family.realm_id == realm_id
        && user_id.is_none_or(|uid| family.user_id == uid)
        && client_id.is_none_or(|cid| family.client_id == cid)
}

/// Whether a token family belongs to one session's listing in a realm.
pub(crate) fn token_family_for_session(
    family: &TokenFamily,
    realm_id: &str,
    session_id: &str,
) -> bool {
    family.realm_id == realm_id && family.session_id.as_deref() == Some(session_id)
}

/// Listing order for token families: newest issued first. Mirrors the SQL
/// backend's `ORDER BY issued_at DESC`.
pub(crate) fn cmp_token_family_listing(a: &TokenFamily, b: &TokenFamily) -> std::cmp::Ordering {
    b.issued_at.cmp(&a.issued_at)
}

/// Whether a CIAM consent grant belongs to a realm/user listing, optionally
/// narrowed to one client.
pub(crate) fn ciam_consent_grant_listed(
    grant: &CiamConsentGrant,
    realm_id: &str,
    user_id: &str,
    client_id: Option<&str>,
) -> bool {
    grant.realm_id == realm_id
        && grant.user_id == user_id
        && client_id.is_none_or(|cid| grant.client_id == cid)
}

/// Listing order for consent grants: granted-at descending, then id
/// ascending. Mirrors the SQL backend's ORDER BY.
pub(crate) fn cmp_ciam_consent_grant_listing(
    a: &CiamConsentGrant,
    b: &CiamConsentGrant,
) -> std::cmp::Ordering {
    b.granted_at_epoch_seconds
        .cmp(&a.granted_at_epoch_seconds)
        .then_with(|| a.id.cmp(&b.id))
}

/// Whether an identity link belongs to a realm/user listing. The SQL
/// backend expresses the same membership in its WHERE clause.
pub(crate) fn ciam_identity_link_listed(
    link: &CiamIdentityLink,
    realm_id: &str,
    user_id: &str,
) -> bool {
    link.realm_id == realm_id && link.user_id == user_id
}

/// Listing order for identity links: most recently linked first, then id.
/// Mirrors the SQL backend's ORDER BY.
pub(crate) fn cmp_ciam_identity_link_listing(
    a: &CiamIdentityLink,
    b: &CiamIdentityLink,
) -> std::cmp::Ordering {
    b.linked_at_epoch_seconds
        .cmp(&a.linked_at_epoch_seconds)
        .then_with(|| a.id.cmp(&b.id))
}

/// Whether a link resolves an external subject for authentication: only
/// verified links, in this realm, for this provider and subject. The SQL
/// backend expresses the same membership in its WHERE clause.
pub(crate) fn ciam_identity_link_resolves(
    link: &CiamIdentityLink,
    realm_id: &str,
    provider: &str,
    external_subject: &str,
) -> bool {
    link.verified
        && link.realm_id == realm_id
        && link.provider == provider
        && link.external_subject == external_subject
}

/// Audit actions recorded for the CIAM and aauth transitions below.
pub(crate) const CIAM_ATTESTATION_PUT: &str = "ciam.attestation.put";
pub(crate) const CIAM_ATTESTATION_REVOKE: &str = "ciam.attestation.revoke";
pub(crate) const AAUTH_ENROLLMENT_PUT: &str = "aauth.agent_enrollment.put";
pub(crate) const AAUTH_ENROLLMENT_REVOKE: &str = "aauth.agent_enrollment.revoke";
pub(crate) const AAUTH_PERSON_TOKEN_CONSENT_REVOKED: &str = "aauth.person_token_consent.revoked";

pub(crate) fn validate_attestation_audit(
    event: &AuditEvent,
    realm: &str,
    user: &str,
    action: &str,
) -> QidResult<()> {
    if event.actor.trim().is_empty()
        || event.realm_id.as_deref() != Some(realm)
        || event.target_type != "user"
        || event.target_id != user
        || event.action != action
    {
        return Err(QidError::BadRequest {
            message:
                "attestation audit must identify the actor, operation and account in its realm"
                    .into(),
        });
    }
    Ok(())
}

pub(crate) fn validate_aauth_enrollment_audit(
    event: &AuditEvent,
    realm: &str,
    user: &str,
    action: &str,
) -> QidResult<()> {
    if event.actor.trim().is_empty()
        || event.realm_id.as_deref() != Some(realm)
        || event.target_type != "user"
        || event.target_id != user
        || event.action != action
    {
        return Err(QidError::BadRequest {
            message:
                "aauth enrollment audit must identify the actor, operation and account in its realm"
                    .into(),
        });
    }
    Ok(())
}

pub(crate) fn validate_aauth_person_token_consent_audit(
    event: &AuditEvent,
    realm: &str,
    user: &str,
    action: &str,
) -> QidResult<()> {
    if event.actor.trim().is_empty()
        || event.realm_id.as_deref() != Some(realm)
        || event.target_type != "user"
        || event.target_id != user
        || event.action != action
    {
        return Err(QidError::BadRequest {
            message:
                "aauth person token consent audit must identify the actor, operation and account in its realm"
                    .into(),
        });
    }
    Ok(())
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

/// Validate an atomic token family rotation:
/// - Family must not be revoked
/// - Presented expected hash must still match current (single consumption)
/// - New hash must differ from current (reuse/replay detection)
pub fn validate_token_family_rotation(
    family: &TokenFamily,
    expected_refresh_hash: &str,
    new_refresh_hash: &str,
) -> QidResult<()> {
    if family.revoked {
        return Err(QidError::Conflict {
            message: format!("token family {} is revoked", family.id),
        });
    }
    if family.current_refresh_hash != expected_refresh_hash {
        return Err(refresh_token_consumed(&family.id));
    }
    if new_refresh_hash == expected_refresh_hash || family.current_refresh_hash == new_refresh_hash
    {
        return Err(QidError::Conflict {
            message: format!("token family {} refresh hash reuse detected", family.id),
        });
    }
    Ok(())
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

/// Validate that an authorization code has not already been used (reuse detection).
pub fn validate_authz_code_reuse(code: &AuthorizationCode) -> QidResult<()> {
    if code.used {
        return Err(QidError::BadRequest {
            message: format!("authorization code {} already used", code.code_hash),
        });
    }
    Ok(())
}

/// A backchannel grant may be approved only while it is pending and live:
/// not yet approved, not consumed, and not expired at the approval instant
/// (`approved_at` doubles as `now`). `user_id` is no part of the check: the
/// grant records its subject at issuance, so `approved_at` alone marks the
/// pending state.
pub(crate) fn validate_backchannel_grant_approval(
    grant: &BackchannelAuthenticationGrant,
    approved_at: u64,
) -> QidResult<()> {
    if grant.approved_at.is_some() || grant.consumed || grant.expires_at <= approved_at {
        return Err(QidError::Conflict {
            message: conflict::backchannel_grant_already_approved(),
        });
    }
    Ok(())
}

/// A device grant may be approved only while it is pending and live:
/// no approver recorded yet, not consumed, and not expired at the approval
/// instant (`approved_at` doubles as `now`).
pub(crate) fn validate_device_grant_approval(
    grant: &DeviceAuthorizationGrant,
    approved_at: u64,
) -> QidResult<()> {
    if grant.user_id.is_some()
        || grant.approved_at.is_some()
        || grant.consumed
        || grant.expires_at <= approved_at
    {
        return Err(QidError::Conflict {
            message: conflict::device_grant_already_approved(),
        });
    }
    Ok(())
}

pub fn auth_code_owner_matches(cur: &AuthorizationCode, exp: &AuthorizationCode) -> bool {
    cur.realm_id == exp.realm_id && cur.client_id == exp.client_id && cur.user_id == exp.user_id
}

/// Validate consent grant state validity (must not be revoked when storing).
pub fn validate_ciam_consent_grant_state(grant: &CiamConsentGrant) -> QidResult<()> {
    if grant.revoked {
        return Err(QidError::BadRequest {
            message: format!("consent grant {} is already revoked", grant.id),
        });
    }
    Ok(())
}

/// Whether an attempt may be recorded against a verification challenge:
/// the presented code hash equals the stored one (compared in constant
/// time), the challenge is unconsumed and unexpired at the attempt
/// instant (expiry is inclusive), and its attempt budget is not exhausted.
/// The SQL backend expresses the same rule as its guarded UPDATE's
/// WHERE clause; realm ownership is decided by the caller's lookup.
pub(crate) fn ciam_challenge_attemptable(
    challenge: &CiamVerificationChallengeRecord,
    expected_code_hash: &str,
    attempted_at: u64,
    max_attempts: u32,
) -> bool {
    qid_core::util::constant_time_eq(
        challenge.code_hash.as_bytes(),
        expected_code_hash.as_bytes(),
    ) && challenge.consumed_at_epoch_seconds.is_none()
        && attempted_at <= challenge.expires_at_epoch_seconds
        && challenge.attempt_count < max_attempts
}

/// Whether a challenge may be confirmed as an email verification: it is
/// bound to this realm and user, on the email channel for the
/// email-verification purpose, unconsumed, unexpired at the attempt
/// instant (expiry is inclusive), and under the attempt limit. The SQL
/// backend expresses the same rule as its guarded UPDATE's WHERE clause.
pub(crate) fn ciam_email_verification_eligible(
    challenge: &CiamVerificationChallengeRecord,
    realm_id: &str,
    user_id: &str,
    attempted_at: u64,
    max_attempts: u32,
) -> bool {
    challenge.realm_id == realm_id
        && challenge.user_id == user_id
        && challenge.channel == "email"
        && challenge.purpose == "email_verification"
        && challenge.consumed_at_epoch_seconds.is_none()
        && attempted_at <= challenge.expires_at_epoch_seconds
        && challenge.attempt_count < max_attempts
}

/// Whether `user` is the current holder of the challenge's address: same
/// realm as the challenge and the challenged address as its stored email.
pub(crate) fn user_holds_challenge_address(
    user: &User,
    challenge: &CiamVerificationChallengeRecord,
) -> bool {
    user.realm_id == challenge.realm_id && user.email.as_deref() == Some(challenge.address.as_str())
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

/// Storage-side reset validation; no caller's earlier token read is authoritative.
pub(crate) fn validate_password_reset(
    token: &qid_core::models::PasswordResetToken,
    realm_id: &qid_core::tenant::RealmId,
    token_hash: &str,
    device_id: Option<&str>,
    credential: &qid_core::models::PasswordCredential,
    now: u64,
) -> QidResult<()> {
    if token.realm_id != realm_id.as_str() || token.user_id != credential.user_id {
        return Err(QidError::BadRequest {
            message: "owner_mismatch".into(),
        });
    }
    if token.consumed_at_epoch_seconds.is_some() {
        return Err(QidError::Conflict {
            message: conflict::password_reset_consumed(),
        });
    }
    let message = if now > token.expires_at_epoch_seconds {
        Some("expired")
    } else if token.device_id.as_deref() != device_id {
        Some("device_mismatch")
    } else if !qid_core::util::constant_time_eq(token_hash, &token.token_hash) {
        Some("token_mismatch")
    } else {
        None
    };
    match message {
        Some(message) => Err(QidError::BadRequest {
            message: message.into(),
        }),
        None => Ok(()),
    }
}

/// Shared bounds keep file and SQL accounting identical, without integer wrapping.
pub(crate) fn password_reset_window_start(
    token: &qid_core::models::PasswordResetToken,
    max_issuances: u32,
    window_seconds: u64,
) -> QidResult<u64> {
    token.validate()?;
    if max_issuances == 0
        || window_seconds == 0
        || [
            Some(token.created_at_epoch_seconds),
            Some(token.expires_at_epoch_seconds),
            token.consumed_at_epoch_seconds,
        ]
        .into_iter()
        .flatten()
        .any(|value| i64::try_from(value).is_err())
    {
        return Err(QidError::BadRequest {
            message: "invalid password reset issuance budget or timestamp".into(),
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

/// A delivered-secret attempt time must fit the stored signed timestamp.
pub(crate) fn delivery_attempt_time(attempted_at: u64) -> Option<i64> {
    i64::try_from(attempted_at).ok()
}

/// Global audit retention is separate from every realm, including `__global__`.
pub(crate) fn audit_retention_stream_id(realm_id: Option<&str>) -> String {
    realm_id.map_or_else(|| "global".into(), |id| format!("realm:{id}"))
}

pub(crate) fn validate_code_selectors(code: &AuthorizationCode) -> QidResult<()> {
    if (code.id_token_verified_claims.is_some() || code.userinfo_verified_claims.is_some())
        && (code.used || i64::try_from(code.expires_at).is_err())
    {
        return Err(QidError::Storage {
            message: "selectors require an unused code with a finite deadline".into(),
        });
    }
    Ok(())
}

pub(crate) fn validate_family_selector(family: &TokenFamily) -> QidResult<()> {
    if family.userinfo_verified_claims.is_some()
        && (family.revoked
            || family
                .refresh_expires_at
                .is_none_or(|t| i64::try_from(t).is_err()))
    {
        return Err(QidError::Storage {
            message: "selector requires an unrevoked family with a finite deadline".into(),
        });
    }
    Ok(())
}

pub(crate) fn refresh_deadline(t: u64) -> QidResult<i64> {
    i64::try_from(t).map_err(|_| QidError::Storage {
        message: "invalid refresh deadline".into(),
    })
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
