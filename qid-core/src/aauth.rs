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
//! domain-separated message:
//!
//! ```text
//! label || 0x00 || len(person_id) || person_id || len(audience) || audience
//! ```
//!
//! where `label` is `b"aauth-ps-subject-v1"` and lengths are 8-byte
//! big-endian. Length-prefixing keeps field splits unambiguous
//! (`ab|cd` vs `a|bcd` derive differently). Output is the full 32-byte
//! digest encoded as base64url without padding (43 characters).

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use hmac::{Hmac, Mac};
use sha2::Sha256;

/// Domain-separation label for AAuth Person Server pairwise subjects.
pub const AAUTH_PS_SUBJECT_LABEL: &[u8] = b"aauth-ps-subject-v1";

/// Derive a pairwise subject for a person at a resource audience.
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
    use super::pairwise_subject;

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
        let serialized = serde_json::to_vec(&self.public_key_jwk)
            .map_err(|_| invalid_agent_enrollment("invalid aauth agent enrollment public key"))?;
        if serialized.len() > AAUTH_AGENT_JWK_MAX_BYTES {
            return Err(invalid_agent_enrollment(
                "invalid aauth agent enrollment public key",
            ));
        }
        let Some(object) = self.public_key_jwk.as_object() else {
            return Err(invalid_agent_enrollment(
                "invalid aauth agent enrollment public key",
            ));
        };
        if object
            .get("kty")
            .and_then(serde_json::Value::as_str)
            .is_none_or(|kty| kty.trim().is_empty())
            || jwk_has_private_material(&self.public_key_jwk)
        {
            return Err(invalid_agent_enrollment(
                "invalid aauth agent enrollment public key",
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
