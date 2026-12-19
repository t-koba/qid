//! Shared utilities used across qid crates.

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use hmac::{Hmac, Mac};
use rsa::{Oaep, PrivateKey, sha2::Sha256 as RsaSha256, traits::PrivateKeyParts as _};
use sha2::{Digest, Sha256};
use std::time::{SystemTime, UNIX_EPOCH};
use subtle::{Choice, ConditionallySelectable as _, ConstantTimeEq as _};

const OAEP_REJECTION_KDF_LABEL: &[u8] = b"qid-oaep-sha256-rejection-kdf-v1";

/// Derive the fixed-length pseudorandom key used when OAEP unwrap does not
/// produce a key of the requested length.
///
/// An HKDF-Extract/Expand-style construction over the already-locked
/// HMAC-SHA256 primitive: keyed by the private exponent and bound to the
/// ciphertext, so one key gives a deterministic result for one ciphertext.
/// This is a uniform-failure aid, not primitive-level implicit rejection.
#[allow(clippy::expect_used)]
fn oaep_rejection_key(private_key: &PrivateKey, ciphertext: &[u8], len: usize) -> Vec<u8> {
    // HMAC accepts any key length; failure would mean the library changed.
    let mut extract = Hmac::<Sha256>::new_from_slice(OAEP_REJECTION_KDF_LABEL)
        .expect("HMAC accepts any key length");
    extract.update(&private_key.d().to_be_bytes());
    let kdk = extract.finalize().into_bytes();

    let mut out = Vec::with_capacity(len);
    let mut previous = Vec::new();
    let mut counter = 0u32;
    while out.len() < len {
        // HMAC accepts any key length; failure would mean the library changed.
        let mut expand = Hmac::<Sha256>::new_from_slice(&kdk).expect("HMAC accepts any key length");
        expand.update(&previous);
        expand.update(ciphertext);
        expand.update(&counter.to_be_bytes());
        previous = expand.finalize().into_bytes().to_vec();
        out.extend_from_slice(&previous);
        counter += 1;
    }
    out.truncate(len);
    out
}

/// Unwrap an OAEP-SHA256 session key with a uniform failure outcome.
///
/// The fallback is derived before the RSA operation and does not depend on its
/// result; both outcomes produce exactly `len` bytes selected in constant time.
/// Downstream authenticated decryption therefore rejects every bad ciphertext
/// the same way and no RSA error reaches callers that can submit chosen
/// ciphertexts.
///
/// The locked rsa 0.10.0 OAEP depadding (`src/algorithms/oaep.rs::decrypt_inner`)
/// discards the first encoded-message octet and compares pHash and the separator
/// with constant-time `crypto-bigint` primitives (`ct_eq`/`ct_assign`). With the
/// crate's default `getrandom` feature, `src/private_key.rs` applies base blinding
/// to the private operation. The fixed-length deterministic fallback here only
/// normalizes what callers observe on rejection: it is not PKCS#1 v1.5 implicit
/// rejection at the primitive, and these source-level observations are not a full
/// timing audit of the boundary.
pub fn decrypt_oaep_sha256_session_key(
    private_key: &PrivateKey,
    ciphertext: &[u8],
    len: usize,
) -> Vec<u8> {
    let rejected = oaep_rejection_key(private_key, ciphertext, len);
    let unwrapped = private_key
        .decrypt(Oaep::<RsaSha256>::new(), ciphertext)
        .unwrap_or_default();
    let accepted = Choice::from(u8::from(unwrapped.len() == len));
    let mut candidate = vec![0u8; len];
    let copied = unwrapped.len().min(len);
    candidate[..copied].copy_from_slice(&unwrapped[..copied]);
    rejected
        .iter()
        .zip(candidate.iter())
        .map(|(fallback, key)| u8::conditional_select(fallback, key, accepted))
        .collect()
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
/// UTF-8. Raw `&` is rejected because it introduces another form field; `=`
/// is data after the field separator has been removed.
pub fn decode_form_component(component: &str) -> Option<String> {
    if !has_valid_percent_escapes(component) || component.as_bytes().contains(&b'&') {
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

/// Decode one independently form-encoded OAuth HTTP Basic credential component
/// (RFC 6749 §2.3.1). Unlike a form value, raw `=` is not data here. Both `=` and
/// `&` must be percent-encoded; decoding runs once and requires valid UTF-8.
pub fn decode_basic_credential_component(component: &str) -> Option<String> {
    if component.contains('=') {
        return None;
    }
    decode_form_component(component)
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

/// Decode unpadded base64url to bytes. Returns `None` on alphabet or
/// padding errors; UTF-8 validation is the caller's job.
pub fn base64_url_decode(input: &str) -> Option<Vec<u8>> {
    URL_SAFE_NO_PAD.decode(input).ok()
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

/// SHA-256 digest of `input`.
pub fn sha256(input: impl AsRef<[u8]>) -> [u8; 32] {
    Sha256::digest(input.as_ref()).into()
}

/// SHA-256 digest of `input`, encoded as lowercase hexadecimal.
pub fn sha256_hex(input: impl AsRef<[u8]>) -> String {
    hex_encode_lower(&sha256(input))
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

/// Derive the effective sector from client metadata, not a trusted binding.
/// Use the sector URI host if supplied, otherwise the first redirect URI
/// host, otherwise the client ID. A supplied URI without a usable host
/// cannot fall back to a different source.
pub fn sector_identifier_for_client(client: &crate::models::Client) -> Option<String> {
    let uri = match &client.sector_identifier_uri {
        Some(uri) => uri,
        None => match client.redirect_uris.first() {
            Some(uri) => uri,
            None => return Some(client.client_id.clone()),
        },
    };
    let parsed = url::Url::parse(uri).ok()?;
    if client.sector_identifier_uri.is_some() && parsed.scheme() != "https" {
        return None;
    }
    parsed.host_str().map(str::to_owned)
}

/// Constant-time equality using `subtle::ConstantTimeEq`.
///
/// Accepts any type implementing `AsRef<[u8]>` (e.g. `&str`, `String`, `&[u8]`).
pub fn constant_time_eq<T: AsRef<[u8]>, U: AsRef<[u8]>>(left: T, right: U) -> bool {
    left.as_ref().ct_eq(right.as_ref()).into()
}

/// Escape the characters that carry meaning in HTML text and in
/// double-quoted attribute values.
pub fn html_escape(value: &str) -> String {
    value
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

#[cfg(test)]
mod html_escape_tests {
    use super::html_escape;

    #[test]
    fn escapes_html_metacharacters() {
        assert_eq!(
            html_escape("<a href=\"x&y\">"),
            "&lt;a href=&quot;x&amp;y&quot;&gt;"
        );
        assert_eq!(html_escape("plain"), "plain");
    }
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
    use super::{decode_basic_credential_component, decode_form_component};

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
        assert_eq!(decode_form_component("a=b").as_deref(), Some("a=b"));
    }

    #[test]
    fn form_component_rejects_malformed_escapes_separators_and_non_utf8() {
        assert_eq!(decode_form_component("bad%2"), None);
        assert_eq!(decode_form_component("a&b"), None);
        assert_eq!(decode_form_component("%FF"), None);
    }

    #[test]
    fn basic_credential_component_requires_encoded_form_separators() {
        assert_eq!(
            decode_basic_credential_component("a%26b%3Dc+%2526").as_deref(),
            Some("a&b=c %26")
        );
        for component in ["a&b", "a=b", "bad%2", "%FF"] {
            assert_eq!(decode_basic_credential_component(component), None);
        }
    }
}

#[cfg(test)]
mod oaep_rejection_tests {
    use super::decrypt_oaep_sha256_session_key;
    use rsa::{
        Oaep, PrivateKey, PublicKey,
        rand_core::{TryCryptoRng, TryRng},
        sha2::Sha256,
    };
    use std::convert::Infallible;

    // Bridge the workspace's `rand` OsRng to the rand_core version used by rsa.
    struct TestRng(rand::rngs::OsRng);

    impl TryRng for TestRng {
        type Error = Infallible;

        fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
            Ok(rand::RngCore::next_u32(&mut self.0))
        }

        fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
            Ok(rand::RngCore::next_u64(&mut self.0))
        }

        fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Self::Error> {
            rand::RngCore::fill_bytes(&mut self.0, dst);
            Ok(())
        }
    }

    impl TryCryptoRng for TestRng {}

    const CEK: [u8; 32] = [0x2a; 32];

    fn key_pair(bits: usize) -> (PrivateKey, PublicKey) {
        let private =
            PrivateKey::new(&mut TestRng(rand::rngs::OsRng), bits).expect("key generation works");
        let public = PublicKey::from(&private);
        (private, public)
    }

    fn encrypt(public: &PublicKey, plaintext: &[u8]) -> Vec<u8> {
        public
            .encrypt(
                &mut TestRng(rand::rngs::OsRng),
                Oaep::<Sha256>::new(),
                plaintext,
            )
            .expect("encryption works")
    }

    #[test]
    fn valid_ciphertext_yields_the_session_key() {
        let (private, public) = key_pair(1024);
        let ciphertext = encrypt(&public, &CEK);
        assert_eq!(
            decrypt_oaep_sha256_session_key(&private, &ciphertext, CEK.len()),
            CEK
        );
    }

    #[test]
    fn rejected_ciphertext_yields_a_deterministic_key_bound_to_key_and_ciphertext() {
        let (private, public) = key_pair(1024);
        let mut ciphertext = encrypt(&public, &CEK);
        let last = ciphertext.len() - 1;
        ciphertext[last] ^= 0x01;
        let rejected = decrypt_oaep_sha256_session_key(&private, &ciphertext, CEK.len());
        assert_eq!(rejected.len(), CEK.len());
        assert_ne!(rejected, CEK);
        assert_eq!(
            rejected,
            decrypt_oaep_sha256_session_key(&private, &ciphertext, CEK.len())
        );

        let second_last = ciphertext.len() - 2;
        ciphertext[second_last] ^= 0x01;
        assert_ne!(
            rejected,
            decrypt_oaep_sha256_session_key(&private, &ciphertext, CEK.len())
        );

        let (other_private, other_public) = key_pair(1024);
        let other_ciphertext = encrypt(&other_public, &CEK);
        assert_ne!(
            decrypt_oaep_sha256_session_key(&private, &other_ciphertext, CEK.len()),
            decrypt_oaep_sha256_session_key(&other_private, &other_ciphertext, CEK.len())
        );
    }

    #[test]
    fn wrong_length_ciphertext_yields_a_fixed_length_rejection_key() {
        let (private, _) = key_pair(1024);
        let rejected = decrypt_oaep_sha256_session_key(&private, b"short", 24);
        assert_eq!(rejected.len(), 24);
        assert_eq!(
            rejected,
            decrypt_oaep_sha256_session_key(&private, b"short", 24)
        );
    }
}

/// Compare a candidate to a known, valid URN under RFC 2141 §5.
pub fn urn_lexically_eq(candidate: &str, urn: &str) -> bool {
    let Some((separator, _)) = urn.match_indices(':').nth(1) else {
        return false;
    };
    let (prefix, nss) = urn.split_at(separator + 1);
    let Some((start, rest)) = candidate.split_at_checked(prefix.len()) else {
        return false;
    };
    if !start.eq_ignore_ascii_case(prefix) || rest.len() != nss.len() {
        return false;
    }
    // The NSS is exact except for the hex digits of percent escapes. Do not decode them.
    let mut escape = 0;
    rest.bytes().zip(nss.bytes()).all(|(a, b)| {
        if escape > 0 {
            escape -= 1;
            a.eq_ignore_ascii_case(&b)
        } else {
            if b == b'%' {
                escape = 2;
            }
            a == b
        }
    })
}

#[cfg(test)]
mod urn_tests {
    use super::urn_lexically_eq;

    #[test]
    fn percent_escape_hex_is_case_insensitive_but_not_decoded() {
        let urn = "urn:example:Profile%2FRegion";
        assert!(urn_lexically_eq("UrN:EXAMPLE:Profile%2fRegion", urn));
        assert!(!urn_lexically_eq("urn:example:Profile/Region", urn));
        assert!(!urn_lexically_eq("urn:example:Profile%2fregion", urn));
    }
}
