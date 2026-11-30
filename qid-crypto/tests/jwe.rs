#![allow(clippy::expect_used, clippy::unwrap_used)]

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use qid_core::error::QidError;
use qid_crypto::jwe::{decrypt_jwe, encrypt_jwe, parse_jwe};

// Static test-only 2048-bit keys avoid randomized RSA key generation in every run.
// The second private key is intentionally unrelated to the public key below.
const PRIVATE_KEY_PEM: &[u8] = include_bytes!("fixtures/jwe_rsa_private.pem");
const PUBLIC_KEY_PEM: &[u8] = include_bytes!("fixtures/jwe_rsa_public.pem");
const WRONG_PRIVATE_KEY_PEM: &[u8] = include_bytes!("fixtures/jwe_rsa_wrong_private.pem");

fn with_iv(jwe: &str, iv: &[u8]) -> String {
    let mut parts = jwe.split('.').map(str::to_owned).collect::<Vec<_>>();
    parts[2] = URL_SAFE_NO_PAD.encode(iv);
    parts.join(".")
}

#[test]
fn jwe_valid_12_byte_iv_roundtrip() {
    let plaintext = b"hello jwe world";
    let jwe = encrypt_jwe(plaintext, PUBLIC_KEY_PEM, "RSA-OAEP-256", "A256GCM").unwrap();
    assert_eq!(parse_jwe(&jwe).unwrap().iv.len(), 12);
    assert_eq!(decrypt_jwe(&jwe, PRIVATE_KEY_PEM).unwrap(), plaintext);
}

#[test]
fn jwe_one_byte_iv_is_rejected_without_panic() {
    let jwe = encrypt_jwe(b"short iv", PUBLIC_KEY_PEM, "RSA-OAEP-256", "A256GCM").unwrap();
    let error = decrypt_jwe(&with_iv(&jwe, &[0x01]), PRIVATE_KEY_PEM).unwrap_err();
    assert_eq!(
        error,
        QidError::BadRequest {
            message: "JWE IV must be 12 bytes for AES-GCM".to_string(),
        }
    );
}

#[test]
fn jwe_thirteen_byte_iv_is_rejected_without_panic() {
    let jwe = encrypt_jwe(b"long iv", PUBLIC_KEY_PEM, "RSA-OAEP-256", "A256GCM").unwrap();
    let error = decrypt_jwe(&with_iv(&jwe, &[0x01; 13]), PRIVATE_KEY_PEM).unwrap_err();
    assert_eq!(
        error,
        QidError::BadRequest {
            message: "JWE IV must be 12 bytes for AES-GCM".to_string(),
        }
    );
}

#[test]
fn jwe_wrong_key_rejected_without_padding_diagnostic() {
    let plaintext = b"secret data";
    let jwe = encrypt_jwe(plaintext, PUBLIC_KEY_PEM, "RSA-OAEP-256", "A256GCM").unwrap();
    let error = decrypt_jwe(&jwe, WRONG_PRIVATE_KEY_PEM).unwrap_err();
    assert!(matches!(error, QidError::Unauthorized { .. }));
    let message = error.message().to_ascii_lowercase();
    assert!(!message.contains("rsa"));
    assert!(!message.contains("oaep"));
    assert!(!message.contains("padding"));
}

#[test]
fn jwe_malformed_encrypted_key_is_indistinguishable_from_wrong_key() {
    let jwe = encrypt_jwe(b"secret data", PUBLIC_KEY_PEM, "RSA-OAEP-256", "A256GCM").unwrap();
    let mut parts = jwe.split('.').map(str::to_owned).collect::<Vec<_>>();
    // A three-byte encrypted key cannot be an OAEP ciphertext for this key.
    parts[1] = "AAAA".to_string();
    let error = decrypt_jwe(&parts.join("."), PRIVATE_KEY_PEM).unwrap_err();
    let wrong_key_error = decrypt_jwe(&jwe, WRONG_PRIVATE_KEY_PEM).unwrap_err();
    assert_eq!(error.message(), wrong_key_error.message());
    let message = error.message().to_ascii_lowercase();
    assert!(!message.contains("rsa"));
    assert!(!message.contains("oaep"));
    assert!(!message.contains("padding"));
}
