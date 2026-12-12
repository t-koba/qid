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
