#![allow(clippy::expect_used, clippy::unwrap_used)]

use qid_core::error::QidError;
use qid_crypto::jwe::{decrypt_jwe, encrypt_jwe};

// Static test-only 2048-bit keys avoid randomized RSA key generation in every run.
// The second private key is intentionally unrelated to the public key below.
const PRIVATE_KEY_PEM: &[u8] = include_bytes!("fixtures/jwe_rsa_private.pem");
const PUBLIC_KEY_PEM: &[u8] = include_bytes!("fixtures/jwe_rsa_public.pem");
const WRONG_PRIVATE_KEY_PEM: &[u8] = include_bytes!("fixtures/jwe_rsa_wrong_private.pem");

#[test]
fn jwe_roundtrip() {
    let plaintext = b"hello jwe world";
    let jwe = encrypt_jwe(plaintext, PUBLIC_KEY_PEM, "RSA-OAEP-256", "A256GCM").unwrap();
    let decrypted = decrypt_jwe(&jwe, PRIVATE_KEY_PEM).unwrap();
    assert_eq!(decrypted, plaintext);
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
