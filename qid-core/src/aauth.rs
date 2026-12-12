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
//! Construction (legacy [`pairwise_subject`]): HMAC-SHA256 keyed by the
//! Person Server secret over a domain-separated message:
//!
//! ```text
//! label || 0x00 || len(person_id) || person_id || len(audience) || audience
//! ```
//!
//! where `label` is `b"aauth-ps-subject-v1"` and lengths are 8-byte
//! big-endian. Length-prefixing keeps field splits unambiguous
//! (`ab|cd` vs `a|bcd` derive differently). Output is the full 32-byte
//! digest encoded as base64url without padding (43 characters).
//!
//! Production issuance must use [`pairwise_subject_for_issuer`], which binds
//! the Person Server issuer as well (`aauth-ps-subject-v2`). The legacy
//! helper is preserved for existing tests and non-issuer comparisons only.

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};

/// Domain-separation label for AAuth Person Server pairwise subjects.
pub const AAUTH_PS_SUBJECT_LABEL: &[u8] = b"aauth-ps-subject-v1";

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

/// Derive a pairwise subject for a person at a resource audience.
///
/// Legacy form without issuer binding, preserved for existing tests and
/// non-issuer comparisons only. Production issuance must use
/// [`pairwise_subject_for_issuer`], which additionally domain-separates the
/// Person Server issuer.
///
/// Returns `None` when any input is empty: an empty secret, person id, or
/// resource audience must never silently derive. All other inputs produce a
/// fixed-length 43-character base64url (no padding) value.
pub fn pairwise_subject(
    ps_secret: &[u8],
    person_id: &str,
    resource_audience: &str,
) -> Option<String> {
    if ps_secret.is_empty() || person_id.is_empty() || resource_audience.is_empty() {
        return None;
    }
    let mut mac = Hmac::<Sha256>::new_from_slice(ps_secret).ok()?;
    mac.update(AAUTH_PS_SUBJECT_LABEL);
    mac.update(&[0x00]);
    for field in [person_id.as_bytes(), resource_audience.as_bytes()] {
        mac.update(&(field.len() as u64).to_be_bytes());
        mac.update(field);
    }
    Some(URL_SAFE_NO_PAD.encode(mac.finalize().into_bytes()))
}

#[cfg(test)]
mod tests {
    use super::{pairwise_subject, pairwise_subject_for_issuer};

    const SECRET_A: &[u8] = b"0123456789abcdef0123456789abcdef";
    const SECRET_B: &[u8] = b"fedcba9876543210fedcba9876543210";

    #[test]
    fn pairwise_subject_is_stable_and_fixed_length() {
        let first = pairwise_subject(SECRET_A, "alice", "https://api.example.com").unwrap();
        let second = pairwise_subject(SECRET_A, "alice", "https://api.example.com").unwrap();
        assert_eq!(first, second);
        assert_eq!(first.len(), 43);
        assert!(
            first
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
        );
    }

    #[test]
    fn pairwise_subject_binds_resource_person_and_secret() {
        let base = pairwise_subject(SECRET_A, "alice", "https://api.example.com").unwrap();
        assert_ne!(
            base,
            pairwise_subject(SECRET_A, "alice", "https://other.example.com").unwrap()
        );
        assert_ne!(
            base,
            pairwise_subject(SECRET_A, "bob", "https://api.example.com").unwrap()
        );
        assert_ne!(
            base,
            pairwise_subject(SECRET_B, "alice", "https://api.example.com").unwrap()
        );
    }

    #[test]
    fn pairwise_subject_has_no_field_split_ambiguity() {
        // Without length-prefixing, ("ab","cd") and ("a","bcd") would collide.
        let left = pairwise_subject(SECRET_A, "ab", "cd").unwrap();
        let right = pairwise_subject(SECRET_A, "a", "bcd").unwrap();
        assert_ne!(left, right);
    }

    #[test]
    fn pairwise_subject_refuses_empty_inputs() {
        assert_eq!(
            pairwise_subject(&[], "alice", "https://api.example.com"),
            None
        );
        assert_eq!(
            pairwise_subject(SECRET_A, "", "https://api.example.com"),
            None
        );
        assert_eq!(pairwise_subject(SECRET_A, "alice", ""), None);
    }

    #[test]
    fn issuer_scoped_subject_is_stable_and_fixed_length() {
        let first = pairwise_subject_for_issuer(
            SECRET_A,
            "https://ps.example.com",
            "alice",
            "https://api.example.com",
        )
        .unwrap();
        let second = pairwise_subject_for_issuer(
            SECRET_A,
            "https://ps.example.com",
            "alice",
            "https://api.example.com",
        )
        .unwrap();
        assert_eq!(first, second);
        assert_eq!(first.len(), 43);
        assert!(
            first
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
        );
    }

    #[test]
    fn issuer_scoped_subject_binds_issuer_person_resource_and_secret() {
        let base = pairwise_subject_for_issuer(
            SECRET_A,
            "https://ps.example.com",
            "alice",
            "https://api.example.com",
        )
        .unwrap();
        // Same secret, person and audience but a different issuer derive differently.
        assert_ne!(
            base,
            pairwise_subject_for_issuer(
                SECRET_A,
                "https://ps-other.example.com",
                "alice",
                "https://api.example.com",
            )
            .unwrap()
        );
        assert_ne!(
            base,
            pairwise_subject_for_issuer(
                SECRET_A,
                "https://ps.example.com",
                "bob",
                "https://api.example.com",
            )
            .unwrap()
        );
        assert_ne!(
            base,
            pairwise_subject_for_issuer(
                SECRET_A,
                "https://ps.example.com",
                "alice",
                "https://other.example.com",
            )
            .unwrap()
        );
        assert_ne!(
            base,
            pairwise_subject_for_issuer(
                SECRET_B,
                "https://ps.example.com",
                "alice",
                "https://api.example.com",
            )
            .unwrap()
        );
    }

    #[test]
    fn issuer_scoped_subject_has_no_field_split_ambiguity() {
        let left =
            pairwise_subject_for_issuer(SECRET_A, "https://ps.example.com", "ab", "cd").unwrap();
        let right =
            pairwise_subject_for_issuer(SECRET_A, "https://ps.example.com", "a", "bcd").unwrap();
        assert_ne!(left, right);
        let left = pairwise_subject_for_issuer(SECRET_A, "ab", "cd", "ef").unwrap();
        let right = pairwise_subject_for_issuer(SECRET_A, "a", "bcd", "ef").unwrap();
        assert_ne!(left, right);
    }

    #[test]
    fn issuer_scoped_subject_refuses_short_key_and_empty_inputs() {
        assert_eq!(
            pairwise_subject_for_issuer(
                b"short",
                "https://ps.example.com",
                "alice",
                "https://api.example.com"
            ),
            None
        );
        assert_eq!(
            pairwise_subject_for_issuer(SECRET_A, "", "alice", "https://api.example.com"),
            None
        );
        assert_eq!(
            pairwise_subject_for_issuer(
                SECRET_A,
                "https://ps.example.com",
                "",
                "https://api.example.com"
            ),
            None
        );
        assert_eq!(
            pairwise_subject_for_issuer(SECRET_A, "https://ps.example.com", "alice", ""),
            None
        );
    }
}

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

/// Required JWK Thumbprint members (RFC 7638 section 3) per key type, in
/// lexicographic order so serialization is the canonical form.
fn thumbprint_required_members(kty: &str) -> Option<&'static [&'static str]> {
    match kty {
        "RSA" => Some(&["e", "kty", "n"]),
        "EC" => Some(&["crv", "kty", "x", "y"]),
        "OKP" => Some(&["crv", "kty", "x"]),
        "oct" => Some(&["k", "kty"]),
        _ => None,
    }
}

/// Compute the JWK Thumbprint (RFC 7638, SHA-256, base64url without padding)
/// of an enrollment public key.
///
/// Returns `None` for any JWK that enrollment rejects as a public key
/// (non-object, blank `kty`, oversized, or private material at any depth) or
/// that lacks the RFC 7638 required string members for its `kty` (including
/// unknown key types). Extra members (`alg`, `kid`, `use`, `x5c`, ...) and
/// member order never affect the output. Symmetric (`oct`) keys always yield
/// `None` because enrollment rejects the `k` parameter as private material.
pub fn jwk_thumbprint(jwk: &serde_json::Value) -> Option<String> {
    if !is_enrollment_public_key_jwk(jwk) {
        return None;
    }
    let object = jwk.as_object()?;
    let kty = object.get("kty")?.as_str()?;
    let members = thumbprint_required_members(kty.trim())?;
    // The member lists above are alphabetical and `serde_json::Map` iterates
    // in lexicographic order, so this serialization is the RFC 7638
    // canonical form regardless of the input member order.
    let mut canonical = serde_json::Map::new();
    for name in members {
        let value = object.get(*name)?.as_str()?;
        if value.is_empty() {
            return None;
        }
        canonical.insert(
            (*name).to_string(),
            serde_json::Value::String(value.to_owned()),
        );
    }
    let json = serde_json::to_string(&canonical).ok()?;
    Some(URL_SAFE_NO_PAD.encode(Sha256::digest(json.as_bytes())))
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
mod agent_enrollment_tests {
    use super::{AgentEnrollment, pairwise_subject};
    use serde_json::json;

    fn enrollment() -> AgentEnrollment {
        AgentEnrollment {
            realm_id: "r".into(),
            person_server_issuer: "https://ps.example.com".into(),
            agent_id: "aauth:local@example.com".into(),
            user_id: "u".into(),
            public_key_jwk: json!({"kty": "OKP", "crv": "Ed25519", "x": "abc"}),
            created_at_epoch_seconds: 10,
            expires_at_epoch_seconds: 20,
            revoked_at_epoch_seconds: None,
        }
    }

    #[test]
    fn valid_enrollment_accepts_public_chain_and_revocation_at_bounds() {
        let mut valid = enrollment();
        valid.public_key_jwk = json!({"kty": "RSA", "n": "x", "e": "AQAB", "x5c": ["cert"]});
        valid.validate().unwrap();
        for revoked in [10, 15, 20] {
            let mut revoked_enrollment = enrollment();
            revoked_enrollment.revoked_at_epoch_seconds = Some(revoked);
            revoked_enrollment.validate().unwrap();
            assert!(!revoked_enrollment.is_usable_at(15));
        }
        assert!(pairwise_subject(b"secret", "p", "a").is_some());
    }

    #[test]
    fn enrollment_rejects_blank_and_untrimmed_owners() {
        for field in ["realm_id", "person_server_issuer", "agent_id", "user_id"] {
            for value in ["", " ", " r", "r "] {
                let mut invalid = enrollment();
                match field {
                    "realm_id" => invalid.realm_id = value.into(),
                    "person_server_issuer" => {
                        invalid.person_server_issuer = if value.trim().is_empty() {
                            value.into()
                        } else {
                            // Keep the issuer strict-form check out of this case.
                            "https://ps.example.com ".into()
                        };
                    }
                    "agent_id" => invalid.agent_id = value.into(),
                    _ => invalid.user_id = value.into(),
                }
                assert!(invalid.validate().is_err(), "{field}={value:?}");
            }
        }
    }

    #[test]
    fn enrollment_rejects_non_strict_issuer_forms() {
        for issuer in [
            "http://ps.example.com",
            "https://PS.example.com",
            "https://ps.example.com/",
            "https://ps.example.com:443",
            "https://ps.example.com/path",
            "not-a-url",
        ] {
            let mut invalid = enrollment();
            invalid.person_server_issuer = issuer.into();
            assert!(invalid.validate().is_err(), "{issuer}");
        }
    }

    #[test]
    fn enrollment_rejects_malformed_agent_ids() {
        for agent_id in [
            "local@example.com",
            "aauth:",
            "aauth:local",
            "aauth:@example.com",
            "aauth:local@",
            "aauth:local@a@b",
            "aauth:lo cal@example.com",
            "aauth:local@exam ple.com",
        ] {
            let mut invalid = enrollment();
            invalid.agent_id = agent_id.into();
            assert!(invalid.validate().is_err(), "{agent_id}");
        }
    }

    #[test]
    fn enrollment_rejects_bad_windows_and_revocation_before_creation() {
        for (created, expires, revoked) in [
            (20, 20, None),
            (21, 20, None),
            (10, 20, Some(9)),
            (10, u64::MAX, None),
            (u64::MAX, u64::MAX, None),
        ] {
            let mut invalid = enrollment();
            invalid.created_at_epoch_seconds = created;
            invalid.expires_at_epoch_seconds = expires;
            invalid.revoked_at_epoch_seconds = revoked;
            assert!(
                invalid.validate().is_err(),
                "{created}/{expires}/{revoked:?}"
            );
        }
    }

    #[test]
    fn enrollment_rejects_non_public_or_oversized_jwks() {
        for jwk in [
            json!("not-an-object"),
            json!([]),
            json!({}),
            json!({"kty": ""}),
            json!({"kty": "  "}),
            json!({"kty": 1}),
            json!({"kty": "oct", "k": "secret"}),
            json!({"kty": "RSA", "n": "x", "e": "AQAB", "d": "secret"}),
            json!({"kty": "EC", "x": "x", "y": "y", "p": "p"}),
            json!({"kty": "EC", "x": "x", "y": "y", "q": "q"}),
            json!({"kty": "OKP", "crv": "Ed25519", "x": "x", "dp": "s"}),
            json!({"kty": "OKP", "crv": "Ed25519", "x": "x", "dq": "s"}),
            json!({"kty": "OKP", "crv": "Ed25519", "x": "x", "qi": "s"}),
            // RSA multi-prime `oth` carries private prime material
            // (RFC 7518 6.3.2.7), including when nested names look benign.
            json!({"kty": "RSA", "n": "x", "e": "AQAB", "oth": [{"r": "prime", "d": "exp", "t": "coef"}]}),
            json!({"kty": "RSA", "n": "x", "e": "AQAB", "oth": []}),
            // Private parameters nested in arrays/objects are still private.
            json!({"kty": "RSA", "n": "x", "e": "AQAB", "x5c": [{"d": "nested"}]}),
            json!({"kty": "RSA", "n": "x", "e": "AQAB", "extra": {"deep": [{"k": "nested"}]}}),
        ] {
            let mut invalid = enrollment();
            invalid.public_key_jwk = jwk.clone();
            assert!(invalid.validate().is_err(), "{jwk}");
        }
        let mut oversized = enrollment();
        oversized.public_key_jwk =
            json!({"kty": "oct", "x": "a".repeat(super::AAUTH_AGENT_JWK_MAX_BYTES)});
        assert!(oversized.validate().is_err());
    }

    #[test]
    fn revocation_transition_ignores_legacy_key_shape() {
        // A key accepted by earlier, looser enrollment rules (e.g. an RSA
        // JWK carrying `oth: []`) must remain revocable even though full
        // validation rejects it now.
        let mut legacy = enrollment();
        legacy.public_key_jwk = serde_json::json!({"kty": "RSA", "n": "x", "e": "AQAB", "oth": []});
        assert!(legacy.validate().is_err());
        assert!(legacy.validate_revocation(15).is_ok());
        assert!(legacy.validate_revocation(10).is_ok());
        assert!(legacy.validate_revocation(9).is_err());
        assert!(legacy.validate_revocation(u64::MAX).is_err());
    }

    #[test]
    fn enrollment_usability_follows_window_and_revocation() {
        let valid = enrollment();
        assert!(!valid.is_usable_at(9));
        assert!(valid.is_usable_at(10));
        assert!(valid.is_usable_at(19));
        assert!(!valid.is_usable_at(20));
        let mut revoked = enrollment();
        revoked.revoked_at_epoch_seconds = Some(15);
        assert!(!revoked.is_usable_at(10));
        assert!(!revoked.is_usable_at(15));
    }
}

#[cfg(test)]
mod thumbprint_tests {
    use super::jwk_thumbprint;
    use serde_json::json;

    /// RFC 7638 section 3.1 example: the required members hash to the
    /// published value no matter the order or extra members.
    #[test]
    fn rfc7638_rsa_example_vector() {
        let minimal = json!({
            "e": "AQAB",
            "kty": "RSA",
            "n": "0vx7agoebGcQSuuPiLJXZptN9nndrQmbXEps2aiAFbWhM78LhWx4cbbfAAtVT86zwu1RK7aPFFxuhDR1L6tSoc_BJECPebWKRXjBZCiFV4n3oknjhMstn64tZ_2W-5JsGY4Hc5n9yBXArwl93lqt7_RN5w6Cf0h4QyQ5v-65YGjQR0_FDW2QvzqY368QQMicAtaSqzs8KJZgnYb9c7d0zgdAZHzu6qMQvRL5hajrn1n91CbOpbISD08qNLyrdkt-bFTWhAI4vMQFh6WeZu0fM4lFd2NcRwr3XPksINHaQ-G_xBniIqbw0Ls1jF44-csFCur-kEgU8awapJzKnqDKgw",
        });
        assert_eq!(
            jwk_thumbprint(&minimal).as_deref(),
            Some("NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs")
        );
        // The full RFC key carries `alg`/`kid` and unordered members without
        // changing the thumbprint.
        let full = json!({
            "kty": "RSA",
            "n": "0vx7agoebGcQSuuPiLJXZptN9nndrQmbXEps2aiAFbWhM78LhWx4cbbfAAtVT86zwu1RK7aPFFxuhDR1L6tSoc_BJECPebWKRXjBZCiFV4n3oknjhMstn64tZ_2W-5JsGY4Hc5n9yBXArwl93lqt7_RN5w6Cf0h4QyQ5v-65YGjQR0_FDW2QvzqY368QQMicAtaSqzs8KJZgnYb9c7d0zgdAZHzu6qMQvRL5hajrn1n91CbOpbISD08qNLyrdkt-bFTWhAI4vMQFh6WeZu0fM4lFd2NcRwr3XPksINHaQ-G_xBniIqbw0Ls1jF44-csFCur-kEgU8awapJzKnqDKgw",
            "e": "AQAB",
            "alg": "RS256",
            "kid": "2011-04-29",
        });
        assert_eq!(jwk_thumbprint(&full), jwk_thumbprint(&minimal));
    }

    #[test]
    fn thumbprint_covers_ec_and_okp_required_members() {
        let ec = json!({
            "kty": "EC",
            "crv": "P-256",
            "x": "MKBCTNIcKUSDii11ySs3526iDZ8AiTo9_TMdyneIMg",
            "y": "4Etl6SRW2YiLUrN5vfvVHuhp7x8PxltmWWlbbM4IFy",
        });
        let first = jwk_thumbprint(&ec).expect("EC thumbprint");
        assert_eq!(first, "w3OCmSa067BTaQ51DzVLPh9Fn91UcB3pbdrp4KI--f0");
        // Member order and extra members do not affect the output.
        let reordered = json!({
            "kid": "extra",
            "y": "4Etl6SRW2YiLUrN5vfvVHuhp7x8PxltmWWlbbM4IFy",
            "kty": "EC",
            "x": "MKBCTNIcKUSDii11ySs3526iDZ8AiTo9_TMdyneIMg",
            "crv": "P-256",
        });
        assert_eq!(jwk_thumbprint(&reordered).as_deref(), Some(first.as_str()));

        let okp = json!({"kty": "OKP", "crv": "Ed25519", "x": "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"});
        let okp_print = jwk_thumbprint(&okp).expect("OKP thumbprint");
        assert_eq!(okp_print, "kPrK_qmxVWaYVA9wwBF6Iuo3vVzz7TxHCTwXBygrS4k");
        assert_ne!(okp_print, first);
    }

    #[test]
    fn thumbprint_rejects_unenrollable_or_incomplete_jwks() {
        // Unknown key type, missing/empty/non-string members, private
        // material (including symmetric `k`), and non-objects all yield None.
        for jwk in [
            json!({"kty": "AKP", "x": "abc"}),
            json!({"kty": "OKP", "crv": "Ed25519"}),
            json!({"kty": "OKP", "crv": "Ed25519", "x": ""}),
            json!({"kty": "OKP", "crv": "Ed25519", "x": 7}),
            json!({"kty": "EC", "crv": "P-256", "x": "a"}),
            json!({"kty": "RSA", "n": "x", "e": "AQAB", "d": "secret"}),
            json!({"kty": "oct", "k": "secret"}),
            json!({"kty": " "}),
            json!({"n": "x"}),
            json!("not-an-object"),
        ] {
            assert_eq!(jwk_thumbprint(&jwk), None, "{jwk}");
        }
    }
}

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

    /// Pending and inside `[created_at, expires_at)`.
    pub fn is_pending_at(&self, now: u64) -> bool {
        self.status == PersonTokenInteractionStatus::Pending
            && now >= self.created_at
            && now < self.expires_at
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
