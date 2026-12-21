//! Minimal AAuth Person Server pairwise subject derivation.
//!
//! Covers draft-hardt-oauth-aauth-protocol-11 §14.1 (directed identifiers)
//! for steps 1-2: derive a pairwise `sub` from a Person Server-held secret,
//! an internal person identifier, and the requesting resource audience.
//!
//! The secret is Person Server-held and independent of signing keys:
//! rotating signing keys does not change subjects, while rotating this
//! secret is a deliberate break (every derived `sub` changes) and requires
//! operator action (re-provision downstream identifiers).
//!
//! Construction: HMAC-SHA256 keyed by the Person Server secret over a
//! domain-separated message (see [`pairwise_subject_for_issuer`]).
//!
//! Length-prefixing keeps field splits unambiguous (`ab|cd` vs `a|bcd`
//! derive differently). Output is the full 32-byte digest encoded as
//! base64url without padding (43 characters).

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use hmac::{Hmac, Mac};
use sha2::Sha256;

/// Domain-separation label for issuer-scoped AAuth Person Server pairwise subjects.
pub const AAUTH_PS_SUBJECT_ISSUER_LABEL: &[u8] = b"aauth-ps-subject-v2";

/// Derive the production pairwise subject for a person at a resource
/// audience under one Person Server issuer.
///
/// HMAC-SHA256 keyed by the Person Server secret over:
///
/// ```text
/// label || 0x00 || len(issuer) || issuer || len(person_id) || person_id || len(audience) || audience
/// ```
///
/// where `label` is `b"aauth-ps-subject-v2"` and lengths are 8-byte
/// big-endian. The issuer binding keeps the same person and resource apart
/// across Person Servers even when they share secret bytes. Returns `None`
/// when the key is shorter than 32 bytes or any other input is empty;
/// understrength keys, an empty issuer, person id, or resource audience must
/// never silently derive. All other inputs produce a
/// fixed-length 43-character base64url (no padding) value.
///
/// The derivation takes no signing-key input by design: rotating JWT signing
/// keys never changes subjects, while rotating the Person Server secret
/// changes every `sub`.
pub fn pairwise_subject_for_issuer(
    ps_secret: &[u8],
    person_server_issuer: &str,
    person_id: &str,
    resource_audience: &str,
) -> Option<String> {
    if ps_secret.len() < 32
        || person_server_issuer.is_empty()
        || person_id.is_empty()
        || resource_audience.is_empty()
    {
        return None;
    }
    let mut mac = Hmac::<Sha256>::new_from_slice(ps_secret).ok()?;
    mac.update(AAUTH_PS_SUBJECT_ISSUER_LABEL);
    mac.update(&[0x00]);
    for field in [
        person_server_issuer.as_bytes(),
        person_id.as_bytes(),
        resource_audience.as_bytes(),
    ] {
        mac.update(&(field.len() as u64).to_be_bytes());
        mac.update(field);
    }
    Some(URL_SAFE_NO_PAD.encode(mac.finalize().into_bytes()))
}

#[cfg(test)]
mod tests;

/// Durable AAuth agent enrollment: a Person Server-issued agent identity
/// (`aauth:local@domain`) bound to one person account, holding the agent's
/// public key (JWK) and validity window.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct AgentEnrollment {
    pub realm_id: String,
    pub person_server_issuer: String,
    /// `aauth:` prefix followed by `local@domain`.
    pub agent_id: String,
    /// Bound person account in the same realm.
    pub user_id: String,
    /// Public key only: JSON object with a nonblank string `kty` and no
    /// private key material anywhere inside it: none of the private
    /// parameters `d`, `p`, `q`, `dp`, `dq`, `qi`, `k` at any depth, and no
    /// `oth` (RSA multi-prime parameters carry private primes, RFC 7518
    /// section 6.3.2.7). (`x5c` is a public certificate chain and is
    /// accepted.)
    pub public_key_jwk: serde_json::Value,
    pub created_at_epoch_seconds: u64,
    /// Exclusive upper bound.
    pub expires_at_epoch_seconds: u64,
    pub revoked_at_epoch_seconds: Option<u64>,
}

/// Maximum serialized size of an enrolled agent JWK, in bytes.
pub const AAUTH_AGENT_JWK_MAX_BYTES: usize = 4096;

/// Private JWK parameters that an enrollment must never carry.
const AAUTH_AGENT_JWK_PRIVATE_PARAMS: [&str; 7] = ["d", "p", "q", "dp", "dq", "qi", "k"];

/// Deep scan for private key material: a private parameter name or `oth`
/// at any nesting depth (including inside arrays such as an RSA `oth`
/// list) disqualifies the JWK as public key material.
fn jwk_has_private_material(value: &serde_json::Value) -> bool {
    match value {
        serde_json::Value::Object(map) => map.iter().any(|(name, nested)| {
            name == "oth"
                || AAUTH_AGENT_JWK_PRIVATE_PARAMS.contains(&name.as_str())
                || jwk_has_private_material(nested)
        }),
        serde_json::Value::Array(items) => items.iter().any(jwk_has_private_material),
        _ => false,
    }
}

/// True when `value` is acceptable as an enrolled agent public key: a JSON
/// object with a nonblank string `kty`, within
/// [`AAUTH_AGENT_JWK_MAX_BYTES`], and no private key material at any depth
/// (see [`AgentEnrollment`] field docs). This is the single public-key gate
/// shared by enrollment validation, thumbprint computation, and signed agent
/// request verification.
pub fn is_enrollment_public_key_jwk(value: &serde_json::Value) -> bool {
    let Ok(serialized) = serde_json::to_vec(value) else {
        return false;
    };
    if serialized.len() > AAUTH_AGENT_JWK_MAX_BYTES {
        return false;
    }
    let Some(object) = value.as_object() else {
        return false;
    };
    if object
        .get("kty")
        .and_then(serde_json::Value::as_str)
        .is_none_or(|kty| kty.trim().is_empty())
    {
        return false;
    }
    !jwk_has_private_material(value)
}

/// Compute the JWK Thumbprint (RFC 7638, SHA-256, base64url without padding)
/// of an enrollment public key.
///
/// Returns `None` for any JWK that enrollment rejects as a public key
/// (non-object, blank `kty`, oversized, or private material at any depth).
/// The digest itself is computed by [`crate::jwk::thumbprint`], so the
/// required members, their canonical order and the ignored extra members
/// (`alg`, `kid`, `use`, `x5c`, ...) are the same everywhere. Symmetric
/// (`oct`) keys always yield `None` because enrollment rejects the `k`
/// parameter as private material.
pub fn jwk_thumbprint(jwk: &serde_json::Value) -> Option<String> {
    if !is_enrollment_public_key_jwk(jwk) {
        return None;
    }
    crate::jwk::thumbprint(jwk)
}

fn invalid_agent_enrollment(message: impl Into<String>) -> crate::error::QidError {
    crate::error::QidError::BadRequest {
        message: message.into(),
    }
}

impl AgentEnrollment {
    /// Structural validity only; this does not authenticate the enrollment.
    /// A present `revoked_at` must be at or after `created_at` (revocation is
    /// recorded, never backdated before issuance); expiry stays exclusive.
    pub fn validate(&self) -> crate::error::QidResult<()> {
        if !crate::identity_assurance::valid_name(&self.realm_id)
            || !crate::identity_assurance::valid_name(&self.person_server_issuer)
            || !crate::identity_assurance::valid_name(&self.agent_id)
            || !crate::identity_assurance::valid_name(&self.user_id)
        {
            return Err(invalid_agent_enrollment(
                "invalid aauth agent enrollment owner or identity",
            ));
        }
        if crate::config::normalize_person_server_origin(&self.person_server_issuer).is_none() {
            return Err(invalid_agent_enrollment(
                "invalid aauth agent enrollment person server issuer",
            ));
        }
        let Some(rest) = self.agent_id.strip_prefix("aauth:") else {
            return Err(invalid_agent_enrollment(
                "invalid aauth agent enrollment agent id",
            ));
        };
        let Some((local, domain)) = rest.split_once('@') else {
            return Err(invalid_agent_enrollment(
                "invalid aauth agent enrollment agent id",
            ));
        };
        if local.is_empty()
            || domain.is_empty()
            || domain.contains('@')
            || rest.chars().any(|c| c.is_control() || c.is_whitespace())
        {
            return Err(invalid_agent_enrollment(
                "invalid aauth agent enrollment agent id",
            ));
        }
        if self.created_at_epoch_seconds >= self.expires_at_epoch_seconds
            || i64::try_from(self.created_at_epoch_seconds).is_err()
            || i64::try_from(self.expires_at_epoch_seconds).is_err()
            || self
                .revoked_at_epoch_seconds
                .is_some_and(|revoked| i64::try_from(revoked).is_err())
        {
            return Err(invalid_agent_enrollment(
                "invalid aauth agent enrollment validity window",
            ));
        }
        if self
            .revoked_at_epoch_seconds
            .is_some_and(|revoked| revoked < self.created_at_epoch_seconds)
        {
            return Err(invalid_agent_enrollment(
                "invalid aauth agent enrollment revocation time",
            ));
        }
        if !is_enrollment_public_key_jwk(&self.public_key_jwk) {
            return Err(invalid_agent_enrollment(
                "invalid aauth agent enrollment public key",
            ));
        }
        Ok(())
    }

    /// Validate only a revocation transition, without re-checking the
    /// stored key against current enrollment rules: hardening enrollment
    /// validation must never make a previously stored credential
    /// irrevocable. The transition requires the revocation time to be in
    /// storage range and not before creation.
    pub fn validate_revocation(
        &self,
        revoked_at_epoch_seconds: u64,
    ) -> Result<(), crate::error::QidError> {
        if revoked_at_epoch_seconds < self.created_at_epoch_seconds
            || i64::try_from(revoked_at_epoch_seconds).is_err()
        {
            return Err(invalid_agent_enrollment(
                "invalid aauth agent enrollment revocation time",
            ));
        }
        Ok(())
    }

    /// Usable for authentication at `now`: unrevoked and inside
    /// `[created_at, expires_at)`.
    pub fn is_usable_at(&self, now: u64) -> bool {
        self.revoked_at_epoch_seconds.is_none()
            && now >= self.created_at_epoch_seconds
            && now < self.expires_at_epoch_seconds
    }
}

#[cfg(test)]
mod agent_enrollment_tests;

#[cfg(test)]
mod thumbprint_tests;

/// Interaction time-to-live: pending person-token interactions expire 600s
/// after creation.
pub const AAUTH_PERSON_TOKEN_INTERACTION_TTL_SECONDS: u64 = 600;

/// Maximum person-token consent lifetime: 30 days in seconds.
pub const AAUTH_PERSON_TOKEN_CONSENT_MAX_SECONDS: u64 = 30 * 24 * 60 * 60;

/// Maximum length for person-token identifier and binding fields.
const PERSON_TOKEN_FIELD_MAX_LEN: usize = 1024;

fn invalid_person_token(message: impl Into<String>) -> crate::error::QidError {
    crate::error::QidError::BadRequest {
        message: message.into(),
    }
}

fn valid_person_token_field(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= PERSON_TOKEN_FIELD_MAX_LEN
        && value.trim() == value
        && !value.chars().any(char::is_control)
}

fn valid_person_token_agent(agent_id: &str) -> bool {
    if !valid_person_token_field(agent_id) {
        return false;
    }
    let Some(rest) = agent_id.strip_prefix("aauth:") else {
        return false;
    };
    let Some((local, domain)) = rest.split_once('@') else {
        return false;
    };
    if local.is_empty()
        || domain.is_empty()
        || domain.contains('@')
        || rest.chars().any(|c| c.is_control() || c.is_whitespace())
    {
        return false;
    }
    true
}

/// Lifecycle status of a person-token consent interaction.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PersonTokenInteractionStatus {
    Pending,
    Approved,
    Denied,
    Expired,
    Superseded,
}

/// A pending user-consent interaction for person-token issuance (step 5b).
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct PersonTokenInteraction {
    pub id: String,
    pub code_hash: String,
    pub realm_id: String,
    pub person_server_issuer: String,
    pub agent_id: String,
    pub agent_key_thumbprint: String,
    pub user_id: String,
    pub resource: String,
    pub status: PersonTokenInteractionStatus,
    pub created_at: u64,
    pub expires_at: u64,
    pub decided_at: Option<u64>,
}

impl PersonTokenInteraction {
    /// Structural validity only; authentication and enrollment usability are
    /// the storage and HTTP layers' jobs.
    pub fn validate(&self) -> crate::error::QidResult<()> {
        for field in [
            &self.id,
            &self.code_hash,
            &self.realm_id,
            &self.agent_id,
            &self.agent_key_thumbprint,
            &self.user_id,
            &self.resource,
        ] {
            if !valid_person_token_field(field) {
                return Err(invalid_person_token(
                    "invalid aauth person token interaction field",
                ));
            }
        }
        if crate::config::normalize_person_server_origin(&self.person_server_issuer).is_none() {
            return Err(invalid_person_token(
                "invalid aauth person token interaction person server issuer",
            ));
        }
        if crate::config::normalize_person_server_origin(&self.resource).is_none() {
            return Err(invalid_person_token(
                "invalid aauth person token interaction resource",
            ));
        }
        if !valid_person_token_agent(&self.agent_id) {
            return Err(invalid_person_token(
                "invalid aauth person token interaction agent id",
            ));
        }
        if self.created_at >= self.expires_at
            || i64::try_from(self.created_at).is_err()
            || i64::try_from(self.expires_at).is_err()
            || self
                .decided_at
                .is_some_and(|decided| i64::try_from(decided).is_err())
        {
            return Err(invalid_person_token(
                "invalid aauth person token interaction validity window",
            ));
        }
        match (&self.status, self.decided_at) {
            (PersonTokenInteractionStatus::Pending, None) => Ok(()),
            (PersonTokenInteractionStatus::Pending, Some(_)) => Err(invalid_person_token(
                "invalid aauth person token interaction decision time",
            )),
            (_, Some(decided)) if decided >= self.created_at => Ok(()),
            _ => Err(invalid_person_token(
                "invalid aauth person token interaction decision time",
            )),
        }
    }
}

/// A durable user-consent grant for person-token issuance.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct PersonTokenConsentGrant {
    pub realm_id: String,
    pub person_server_issuer: String,
    pub agent_id: String,
    pub agent_key_thumbprint: String,
    pub user_id: String,
    pub resource: String,
    pub granted_at: u64,
    pub expires_at: u64,
    pub revoked_at: Option<u64>,
}

impl PersonTokenConsentGrant {
    /// Structural validity only.
    pub fn validate(&self) -> crate::error::QidResult<()> {
        for field in [
            &self.realm_id,
            &self.agent_id,
            &self.agent_key_thumbprint,
            &self.user_id,
            &self.resource,
        ] {
            if !valid_person_token_field(field) {
                return Err(invalid_person_token(
                    "invalid aauth person token consent grant field",
                ));
            }
        }
        if crate::config::normalize_person_server_origin(&self.person_server_issuer).is_none() {
            return Err(invalid_person_token(
                "invalid aauth person token consent grant person server issuer",
            ));
        }
        if crate::config::normalize_person_server_origin(&self.resource).is_none() {
            return Err(invalid_person_token(
                "invalid aauth person token consent grant resource",
            ));
        }
        if !valid_person_token_agent(&self.agent_id) {
            return Err(invalid_person_token(
                "invalid aauth person token consent grant agent id",
            ));
        }
        if self.granted_at >= self.expires_at
            || i64::try_from(self.granted_at).is_err()
            || i64::try_from(self.expires_at).is_err()
            || self
                .revoked_at
                .is_some_and(|revoked| i64::try_from(revoked).is_err())
        {
            return Err(invalid_person_token(
                "invalid aauth person token consent grant validity window",
            ));
        }
        if self
            .revoked_at
            .is_some_and(|revoked| revoked < self.granted_at)
        {
            return Err(invalid_person_token(
                "invalid aauth person token consent grant revocation time",
            ));
        }
        Ok(())
    }

    /// Unrevoked and inside `[granted_at, expires_at)`.
    pub fn is_active_at(&self, now: u64) -> bool {
        self.revoked_at.is_none() && now >= self.granted_at && now < self.expires_at
    }
}

/// Consent expiry for a grant decided at `now` under an enrollment that
/// expires at `enrollment_expires`: the earlier of `now + 30d` and the
/// enrollment expiry, saturating on overflow.
pub fn consent_grant_expiry(now: u64, enrollment_expires: u64) -> u64 {
    now.saturating_add(AAUTH_PERSON_TOKEN_CONSENT_MAX_SECONDS)
        .min(enrollment_expires)
}

/// User decision for a person-token consent interaction.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PersonTokenConsentDecision {
    Approve,
    Deny,
}

/// Outcome of deciding a person-token consent interaction.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PersonTokenConsentDecisionOutcome {
    NotFound,
    UserMismatch,
    Unavailable(PersonTokenInteraction),
    Decided {
        interaction: PersonTokenInteraction,
        grant: Option<PersonTokenConsentGrant>,
    },
}
