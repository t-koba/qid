//! Single-snapshot projection for OpenID Connect for Identity Assurance, Errata 1 §5.
//! The caller authenticates the client, checks account lifecycle and binding, validates
//! the external attestation and its evidence (including revocation), and supplies current
//! grants. This module neither verifies evidence nor fills gaps from profile data.

use std::collections::{BTreeMap, HashSet};

use serde_json::{Map, Value, json};
use time::{OffsetDateTime, format_description::well_known::Rfc3339};

use crate::{
    CiamConsentGrant, QidError, QidResult,
    config::{AttestationPolicy, RealmConfig},
    models::{Client, VerifiedClaimsSelector},
};

/// Call with the current registered client and the explicit authorization scopes
/// (or scopes bound to an already selected code/family). Not a consent decision.
pub fn release_policy<'a>(
    realm: &'a RealmConfig,
    client: &Client,
    scopes: &[String],
    cimd: bool,
) -> Option<&'a AttestationPolicy> {
    let protocols = &realm.protocols;
    let policy = &protocols.ciam.attestation;
    (!cimd
        && client.realm_id == realm.id
        && protocols.oauth.cimd_admission(&client.client_id).is_none()
        && protocols.oidc.enabled
        && protocols.oidc.authorization_code.enabled
        && client.grant_types.iter().any(|g| g == "authorization_code")
        && scopes.iter().any(|s| s == "openid")
        && protocols.ciam.identity_proofing
        && protocols.ciam.consent
        && !policy.allowed_claims.is_empty()
        && !policy.allowed_frameworks.is_empty()
        && policy.release_client_ids.contains(&client.client_id))
    .then_some(policy)
}

/// Narrow one request without dropping a verification constraint. As in project,
/// an explicitly empty claims object asks for proofing only.
pub fn select(
    mut fields: Map<String, Value>,
    policy: &AttestationPolicy,
) -> Option<VerifiedClaimsSelector> {
    if fields.len() != 2 {
        return None;
    }
    for (name, selector) in fields.get_mut("verification")?.as_object_mut()? {
        match name.as_str() {
            "trust_framework"
                if matches_string(selector, |v| {
                    policy.allowed_frameworks.iter().any(|f| f == v)
                }) =>
            {
                if let Some(values) = selector.get_mut("values").and_then(Value::as_array_mut) {
                    values.retain(|v| policy.allowed_frameworks.iter().any(|f| v == f));
                }
            }
            "time" if matches_age(selector, 0, true) => (),
            _ => return None,
        }
    }
    let claims = fields.get_mut("claims")?.as_object_mut()?;
    claims.retain(|name, selector| {
        name != "time" && policy.allowed_claims.contains(name) && matches_string(selector, |_| true)
    });
    Some(VerifiedClaimsSelector(fields))
}

/// One proofing event. Only strings explicitly verified together belong in `claims`.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Attestation {
    pub realm_id: String,
    pub user_id: String,
    pub trust_framework: String,
    pub verified_at_epoch_seconds: u64,
    /// Exclusive upper bound.
    pub expires_at_epoch_seconds: u64,
    pub claims: BTreeMap<String, String>,
}

pub(crate) fn valid_name(s: &str) -> bool {
    !s.is_empty() && s.trim() == s && !s.chars().any(char::is_control)
}

impl Attestation {
    /// Structural and temporal validity only; this does not authenticate evidence.
    pub fn validate_current(&self, now: u64) -> QidResult<()> {
        if !valid_name(&self.realm_id)
            || !valid_name(&self.user_id)
            || !valid_name(&self.trust_framework)
            || self
                .claims
                .keys()
                .any(|name| name == "time" || !valid_name(name))
            || self.verified_at_epoch_seconds == 0
            || self.verified_at_epoch_seconds > now
            || now >= self.expires_at_epoch_seconds
            || rfc3339(self.expires_at_epoch_seconds).is_none()
        {
            return Err(QidError::BadRequest {
                message: "invalid or non-current identity attestation".into(),
            });
        }
        Ok(())
    }
}

/// Exact target and caller policy. Empty lists authorize nothing in their category.
pub struct Release<'a> {
    pub realm_id: &'a str,
    pub user_id: &'a str,
    pub client_id: &'a str,
    pub allowed_frameworks: &'a [&'a str],
    pub allowed_claims: &'a [&'a str],
    pub grants: &'a [CiamConsentGrant],
    pub now_epoch_seconds: u64,
}

fn matches_string(selector: &Value, accepts: impl Fn(&str) -> bool) -> bool {
    match selector {
        Value::Null => true,
        Value::Object(fields) if fields.is_empty() => true,
        Value::Object(fields) if fields.len() == 1 => {
            fields
                .get("value")
                .and_then(Value::as_str)
                .is_some_and(&accepts)
                || fields
                    .get("values")
                    .and_then(Value::as_array)
                    .is_some_and(|vs| {
                        vs.iter().all(Value::is_string)
                            && vs.iter().filter_map(Value::as_str).any(accepts)
                    })
        }
        _ => false,
    }
}

fn matches_age(selector: &Value, age: u64, consented: bool) -> bool {
    match selector {
        Value::Null => true,
        Value::Object(fields) => {
            fields.is_empty()
                || (consented
                    && fields.len() == 1
                    && fields
                        .get("max_age")
                        .and_then(Value::as_u64)
                        .is_some_and(|max| age <= max))
        }
        _ => false,
    }
}

fn rfc3339(seconds: u64) -> Option<String> {
    OffsetDateTime::from_unix_timestamp(seconds.try_into().ok()?)
        .ok()?
        .format(&Rfc3339)
        .ok()
}

/// Current snapshot plus active exact grants, or omit. The snapshot must be
/// current; `None` omits without signalling. Merges the supplied grants with
/// the caller policy before projecting.
pub fn release(
    request: &Value,
    snapshot: Option<&Attestation>,
    release: &Release<'_>,
) -> Option<Value> {
    let snapshot = snapshot?;
    snapshot.validate_current(release.now_epoch_seconds).ok()?;
    project(request, snapshot, release)
}

/// Takes and returns the **value** of `verified_claims`; `None` means omit it.
/// Requires `verification` and `claims` objects; `{}` for claims requests proofing only.
/// Leaves accept null or an empty object, strings support `value` or `values`, and
/// verification `time` supports `max_age` in seconds. Unsupported verification constraints
/// (including evidence) suppress the envelope; unmatched claims are omitted individually.
/// Consent `verified_claims` releases the framework; `verified_claims.time` is reserved
/// for the timestamp (including any age comparison), and other fields each require `verified_claims.<name>`.
pub fn project(request: &Value, snapshot: &Attestation, release: &Release<'_>) -> Option<Value> {
    let fields = request.as_object()?;
    let verification = fields.get("verification")?.as_object()?;
    let requested = fields.get("claims")?.as_object()?;
    let framework = snapshot.trust_framework.as_str();
    let now = release.now_epoch_seconds;
    let age = now.checked_sub(snapshot.verified_at_epoch_seconds)?;
    if fields.len() != 2
        || snapshot.realm_id != release.realm_id
        || snapshot.user_id != release.user_id
        || now >= snapshot.expires_at_epoch_seconds
        || framework.trim().is_empty()
        || !release.allowed_frameworks.contains(&framework)
    {
        return None;
    }

    let permissions: HashSet<_> = release
        .grants
        .iter()
        .filter(|g| {
            !g.revoked
                && g.granted_at_epoch_seconds <= now
                && g.realm_id == release.realm_id
                && g.user_id == release.user_id
                && g.client_id == release.client_id
                && g.validate().is_ok()
        })
        .flat_map(|g| g.granted_claims.iter().map(String::as_str))
        .collect();
    let disclose_time = permissions.contains("verified_claims.time");
    if !permissions.contains("verified_claims")
        || !verification
            .iter()
            .all(|(name, selector)| match name.as_str() {
                "trust_framework" => matches_string(selector, |s| s == framework),
                "time" => matches_age(selector, age, disclose_time),
                _ => false,
            })
    {
        return None;
    }
    let mut proof = json!({"trust_framework": framework});
    if verification.contains_key("time") && disclose_time {
        proof["time"] = Value::String(rfc3339(snapshot.verified_at_epoch_seconds)?);
    }
    let mut claims = Map::new();
    for (name, selector) in requested {
        if name == "time"
            || name.trim().is_empty()
            || !release.allowed_claims.contains(&name.as_str())
            || !permissions.contains(format!("verified_claims.{name}").as_str())
        {
            continue;
        }
        if let Some(value) = snapshot
            .claims
            .get(name)
            .filter(|v| matches_string(selector, |s| s == *v))
        {
            claims.insert(name.clone(), Value::String(value.clone()));
        }
    }
    Some(json!({"verification": proof, "claims": claims}))
}

#[cfg(test)]
#[path = "identity_assurance/tests.rs"]
mod tests;
