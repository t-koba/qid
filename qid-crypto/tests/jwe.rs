#![allow(clippy::expect_used, clippy::unwrap_used)]

use aes_gcm::{
    Aes256Gcm, Key, KeyInit, Nonce,
    aead::{Aead, Payload},
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use getrandom::{SysRng, rand_core::TryRng};
use qid_core::error::QidError;
use qid_crypto::jwe::{decrypt_jwe, encrypt_jwe, parse_jwe};
use rsa::{Oaep, PublicKey, pkcs8::DecodePublicKey, sha2::Sha256};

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

fn with_header(jwe: &str, header: &str) -> String {
    let mut parts = jwe.split('.').map(str::to_owned).collect::<Vec<_>>();
    parts[0] = URL_SAFE_NO_PAD.encode(header.as_bytes());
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

#[test]
fn jwe_valid_protected_header_is_accepted() {
    let jwe = encrypt_jwe(b"header test", PUBLIC_KEY_PEM, "RSA-OAEP-256", "A256GCM").unwrap();
    let header =
        r#"{"alg":"RSA-OAEP-256","enc":"A256GCM","kid":"key-1","typ":"JWE","cty":"text/plain"}"#;
    let payload = parse_jwe(&with_header(&jwe, header)).unwrap();
    assert_eq!(payload.header.alg.as_deref(), Some("RSA-OAEP-256"));
    assert_eq!(payload.header.enc.as_deref(), Some("A256GCM"));
    assert_eq!(payload.header.kid.as_deref(), Some("key-1"));
    assert_eq!(payload.header.typ.as_deref(), Some("JWE"));
    assert_eq!(payload.header.cty.as_deref(), Some("text/plain"));
}

#[test]
fn jwe_duplicate_protected_header_members_are_rejected() {
    let jwe = encrypt_jwe(b"duplicate test", PUBLIC_KEY_PEM, "RSA-OAEP-256", "A256GCM").unwrap();
    for (member, header) in [
        (
            "alg",
            r#"{"alg":"RSA-OAEP-256","alg":"dir","enc":"A256GCM"}"#,
        ),
        (
            "enc",
            r#"{"alg":"RSA-OAEP-256","enc":"A256GCM","enc":"A128GCM"}"#,
        ),
        (
            "kid",
            r#"{"alg":"RSA-OAEP-256","enc":"A256GCM","kid":"one","kid":"two"}"#,
        ),
    ] {
        let error = parse_jwe(&with_header(&jwe, header)).unwrap_err();
        assert!(
            matches!(
                &error,
                QidError::BadRequest { message }
                    if message.starts_with(&format!(
                        "invalid JWE header JSON: duplicate JSON member name: {member}"
                    ))
            ),
            "unexpected error: {error}"
        );
    }
}

#[test]
fn jwe_duplicate_nested_header_member_is_rejected() {
    let jwe = encrypt_jwe(b"nested test", PUBLIC_KEY_PEM, "RSA-OAEP-256", "A256GCM").unwrap();
    let header = r#"{"alg":"RSA-OAEP-256","enc":"A256GCM","extra":{"x":1,"x":2}}"#;
    let error = parse_jwe(&with_header(&jwe, header)).unwrap_err();
    assert!(
        matches!(
            &error,
            QidError::BadRequest { message }
                if message.starts_with("invalid JWE header JSON: duplicate JSON member name: x")
        ),
        "unexpected error: {error}"
    );
}

#[test]
fn jwe_external_ciphertext_with_encoded_header_as_aad_is_accepted() {
    let plaintext = b"externally sealed JWE payload";
    let header = r#"{"alg":"RSA-OAEP-256","enc":"A256GCM","kid":"external-key"}"#;
    let header_b64 = URL_SAFE_NO_PAD.encode(header.as_bytes());

    let mut cek = [0u8; 32];
    let mut iv = [0u8; 12];
    SysRng.try_fill_bytes(&mut cek).unwrap();
    SysRng.try_fill_bytes(&mut iv).unwrap();

    let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(&cek));
    let ct_with_tag = cipher
        .encrypt(
            Nonce::from_slice(&iv),
            Payload {
                msg: plaintext,
                aad: header_b64.as_bytes(),
            },
        )
        .expect("AES-GCM encryption must succeed");
    let (ciphertext, auth_tag) = ct_with_tag.split_at(ct_with_tag.len() - 16);
    let public_key =
        PublicKey::from_public_key_pem(std::str::from_utf8(PUBLIC_KEY_PEM).unwrap()).unwrap();
    let encrypted_key = public_key
        .encrypt(&mut SysRng, Oaep::<Sha256>::new(), &cek)
        .expect("RSA-OAEP-256 key wrapping must succeed");

    let jwe = format!(
        "{header_b64}.{}.{}.{}.{}",
        URL_SAFE_NO_PAD.encode(encrypted_key),
        URL_SAFE_NO_PAD.encode(iv),
        URL_SAFE_NO_PAD.encode(ciphertext),
        URL_SAFE_NO_PAD.encode(auth_tag),
    );

    assert_eq!(decrypt_jwe(&jwe, PRIVATE_KEY_PEM).unwrap(), plaintext);
}

#[test]
fn jwe_swapped_protected_header_kid_is_rejected() {
    let jwe = encrypt_jwe(
        b"header-bound secret",
        PUBLIC_KEY_PEM,
        "RSA-OAEP-256",
        "A256GCM",
    )
    .unwrap();
    let original_header = jwe.split('.').next().unwrap();
    let header_json = String::from_utf8(URL_SAFE_NO_PAD.decode(original_header).unwrap()).unwrap();
    let swapped_header = header_json.replace("\"kid\":null", "\"kid\":\"swapped\"");
    assert_ne!(swapped_header, header_json);

    let tampered = with_header(&jwe, &swapped_header);
    let original_parts = jwe.split('.').collect::<Vec<_>>();
    let tampered_parts = tampered.split('.').collect::<Vec<_>>();
    assert_eq!(&original_parts[1..], &tampered_parts[1..]);

    assert!(matches!(
        decrypt_jwe(&tampered, PRIVATE_KEY_PEM),
        Err(QidError::Unauthorized { .. })
    ));
}
