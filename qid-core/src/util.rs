//! Shared utilities used across qid crates.

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use hmac::{Hmac, Mac};
use rand::RngCore as _;
use rsa::{Oaep, PrivateKey, sha2::Sha256 as RsaSha256};
use sha2::{Digest, Sha256};
use std::time::{SystemTime, UNIX_EPOCH};
use subtle::ConstantTimeEq as _;

/// Unwrap an OAEP-SHA256 session key with implicit rejection.
///
/// A padding failure returns a random key of the requested length instead of an
/// error, so downstream authenticated decryption rejects every bad ciphertext
/// the same way. The RSA error never reaches callers that can submit chosen
/// ciphertexts.
pub fn decrypt_oaep_sha256_session_key(
    private_key: &PrivateKey,
    ciphertext: &[u8],
    len: usize,
) -> Vec<u8> {
    match private_key.decrypt(Oaep::<RsaSha256>::new(), ciphertext) {
        Ok(key) if key.len() == len => key,
        _ => {
            let mut key = vec![0u8; len];
            rand::rngs::OsRng.fill_bytes(&mut key);
            key
        }
    }
}

/// Current wall-clock time in seconds since the Unix epoch.
///
/// Returns 0 and logs a warning if the system clock is before the Unix epoch.
pub fn now_seconds() -> u64 {
    match SystemTime::now().duration_since(UNIX_EPOCH) {
        Ok(duration) => duration.as_secs(),
        Err(e) => {
            tracing::warn!("clock before unix epoch: {e}");
            0
        }
    }
}

/// Whether every `%` in a raw string introduces two hexadecimal digits
/// (RFC 3986 §2.1). `Url::parse` tolerates malformed escapes and preserves
/// them, so exact identifiers checked after parsing need this raw rule too.
pub fn has_valid_percent_escapes(value: &str) -> bool {
    let bytes = value.as_bytes();
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'%'
            && (index + 2 >= bytes.len()
                || !bytes[index + 1].is_ascii_hexdigit()
                || !bytes[index + 2].is_ascii_hexdigit())
        {
            return false;
        }
        index += 1;
    }
    true
}

/// Decode one `application/x-www-form-urlencoded` component.
///
/// `url::form_urlencoded::parse` decodes UTF-8 lossily, so the bytes are
/// decoded here and converted with `String::from_utf8` to reject invalid
/// UTF-8. Raw `&`/`=` would introduce further components and are rejected.
pub fn decode_form_component(component: &str) -> Option<String> {
    if !has_valid_percent_escapes(component)
        || component
            .as_bytes()
            .iter()
            .any(|byte| matches!(byte, b'&' | b'='))
    {
        return None;
    }
    let bytes = component.as_bytes();
    let mut decoded = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        match bytes[index] {
            b'+' => {
                decoded.push(b' ');
                index += 1;
            }
            b'%' => {
                let high = (bytes[index + 1] as char).to_digit(16)? as u8;
                let low = (bytes[index + 2] as char).to_digit(16)? as u8;
                decoded.push(high << 4 | low);
                index += 3;
            }
            byte => {
                decoded.push(byte);
                index += 1;
            }
        }
    }
    String::from_utf8(decoded).ok()
}

/// Whether a string is an RFC 6265 cookie-name token. Names outside this
/// alphabet are never issued by qid; accepting them in a Cookie header would
/// let a non-prefixed name normalize to a protected `__Host-` name.
pub fn is_cookie_name_token(value: &str) -> bool {
    !value.is_empty()
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&byte))
}

/// Encode bytes as unpadded base64url.
pub fn base64_url_encode(bytes: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

/// SHA-256 digest of `input`, encoded as unpadded base64url.
pub fn sha256_base64url(input: impl AsRef<[u8]>) -> String {
    let hash = Sha256::digest(input.as_ref());
    base64_url_encode(&hash)
}

/// Encode bytes as lowercase hexadecimal.
pub fn hex_encode_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
    out
}

/// SHA-256 digest of `input`, encoded as lowercase hexadecimal.
pub fn sha256_hex(input: impl AsRef<[u8]>) -> String {
    hex_encode_lower(&Sha256::digest(input.as_ref()))
}

/// HMAC-SHA-256 digest of `input`, encoded as unpadded base64url.
#[allow(clippy::expect_used)]
pub fn hmac_sha256_base64url(key: &[u8], input: impl AsRef<[u8]>) -> String {
    // HMAC accepts keys of any length; construction failure would indicate a library invariant change.
    let mut mac = Hmac::<Sha256>::new_from_slice(key).expect("HMAC accepts any key length");
    mac.update(input.as_ref());
    let result = mac.finalize().into_bytes();
    base64_url_encode(&result)
}

/// Hash an OAuth client secret for repository storage.
pub fn client_secret_hash(secret: &str) -> String {
    sha256_base64url(format!("qid-client-secret-v1:{secret}"))
}

/// Compute a pairwise subject identifier per OIDC Core §8.1.
///
/// The key comes from the provider-held realm secret, not from the public
/// issuer: anyone can observe the issuer, but only the provider can derive
/// the PPID. The issuer is still part of the message, so a change of realm
/// issuer changes the identifier even when the secret is reused.
pub fn compute_pairwise_sub(
    public_sub: &str,
    sector_identifier: &str,
    issuer: &str,
    pairwise_secret: &[u8],
) -> String {
    compute_pairwise_identifier(
        public_sub,
        sector_identifier,
        issuer,
        pairwise_secret,
        b"qid-pairwise-v1:",
    )
}

/// Domain-separated pairwise identifier primitive shared by OIDC and SAML.
///
/// `domain_label` keeps identifiers for the same realm, subject and party
/// distinct across protocols. The message binds issuer, subject and party
/// with unambiguous separators; the output is 16 base64url bytes.
#[allow(clippy::expect_used)]
pub fn compute_pairwise_identifier(
    public_sub: &str,
    sector_identifier: &str,
    issuer: &str,
    pairwise_secret: &[u8],
    domain_label: &[u8],
) -> String {
    let mut key = domain_label.to_vec();
    key.extend_from_slice(pairwise_secret);
    // HMAC accepts keys of any length; construction failure would indicate a library invariant change.
    let mut mac = Hmac::<Sha256>::new_from_slice(&key).expect("HMAC accepts any key length");
    mac.update(issuer.as_bytes());
    mac.update(b"\x00");
    mac.update(public_sub.as_bytes());
    mac.update(b"\x00");
    mac.update(sector_identifier.as_bytes());
    let result = mac.finalize().into_bytes();
    URL_SAFE_NO_PAD.encode(&result[..16])
}

/// Resolve the sector identifier for a client per OIDC Core §8.1.
///
/// Priority:
/// 1. Host from `sector_identifier_uri`
/// 2. Host from first `redirect_uri`
/// 3. `client_id`
pub fn sector_identifier_for_client(client: &crate::models::Client) -> String {
    if let Some(uri) = &client.sector_identifier_uri
        && let Ok(parsed) = url::Url::parse(uri)
        && let Some(host) = parsed.host_str()
    {
        return host.to_string();
    }
    if let Some(uri) = client.redirect_uris.first()
        && let Ok(parsed) = url::Url::parse(uri)
        && let Some(host) = parsed.host_str()
    {
        return host.to_string();
    }
    client.client_id.clone()
}

/// Constant-time equality using `subtle::ConstantTimeEq`.
///
/// Accepts any type implementing `AsRef<[u8]>` (e.g. `&str`, `String`, `&[u8]`).
pub fn constant_time_eq<T: AsRef<[u8]>, U: AsRef<[u8]>>(left: T, right: U) -> bool {
    left.as_ref().ct_eq(right.as_ref()).into()
}

#[cfg(test)]
mod hex_tests {
    use super::{hex_encode_lower, sha256_hex};

    #[test]
    fn hex_encoding_is_lowercase_and_byte_complete() {
        assert_eq!(
            hex_encode_lower(&[0x00, 0x0f, 0x10, 0xab, 0xff]),
            "000f10abff"
        );
    }

    #[test]
    fn sha256_hex_matches_known_vector() {
        assert_eq!(
            sha256_hex("abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }
}

#[cfg(test)]
mod pairwise_subject_tests {
    use super::compute_pairwise_sub;

    const SECRET_A: &[u8] = b"0123456789abcdef0123456789abcdef";
    const SECRET_B: &[u8] = b"fedcba9876543210fedcba9876543210";
    const ISSUER: &str = "https://id.example.com/realms/corp";

    fn sub(user: &str, sector: &str, issuer: &str, secret: &[u8]) -> String {
        compute_pairwise_sub(user, sector, issuer, secret)
    }

    #[test]
    fn pairwise_subject_is_stable_and_bound_to_secret_user_sector_and_issuer() {
        let ppid = sub("alice", "rp.example.com", ISSUER, SECRET_A);
        assert_eq!(ppid, sub("alice", "rp.example.com", ISSUER, SECRET_A));
        assert_eq!(ppid.len(), 22);
        assert!(
            ppid.bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
        );

        assert_ne!(ppid, sub("alice", "rp.example.com", ISSUER, SECRET_B));
        assert_ne!(ppid, sub("bob", "rp.example.com", ISSUER, SECRET_A));
        assert_ne!(ppid, sub("alice", "other.example.com", ISSUER, SECRET_A));
        assert_ne!(
            ppid,
            sub(
                "alice",
                "rp.example.com",
                "https://id.example.com/realms/other",
                SECRET_A
            )
        );
    }
}

#[cfg(test)]
mod form_component_tests {
    use super::decode_form_component;

    #[test]
    fn form_component_decodes_plus_and_percent_escapes_once() {
        assert_eq!(
            decode_form_component("encoded%2Bclient%26id").as_deref(),
            Some("encoded+client&id")
        );
        assert_eq!(
            decode_form_component("p%40ss%3A+w%2Brd%25").as_deref(),
            Some("p@ss: w+rd%")
        );
    }

    #[test]
    fn form_component_rejects_malformed_escapes_separators_and_non_utf8() {
        assert_eq!(decode_form_component("bad%2"), None);
        assert_eq!(decode_form_component("a&b"), None);
        assert_eq!(decode_form_component("a=b"), None);
        assert_eq!(decode_form_component("%FF"), None);
    }
}
