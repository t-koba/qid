use super::*;
use aes_gcm::{
    Aes256Gcm, KeyInit, Nonce,
    aead::{Aead, Payload},
};
use rand::RngCore;
use sha2::{Digest, Sha256};

fn session_index_cipher(private_key_pem: &[u8]) -> Aes256Gcm {
    let mut hash = Sha256::new();
    hash.update(b"qid-saml/session-index/v1\0");
    hash.update(private_key_pem);
    Aes256Gcm::new(&hash.finalize())
}

/// Encrypt the session ID with fresh randomness and authenticate the requesting SP.
pub(crate) fn bind_session_index_to_sp(
    session_id: &str,
    sp_entity_id: &str,
    private_key_pem: &[u8],
) -> QidResult<String> {
    let mut nonce = [0u8; 12]; // AES-GCM's 96-bit nonce.
    rand::rngs::OsRng
        .try_fill_bytes(&mut nonce)
        .map_err(|_| QidError::Crypto {
            message: "failed to generate SAML SessionIndex nonce".into(),
        })?;
    let ciphertext = session_index_cipher(private_key_pem)
        .encrypt(
            Nonce::from_slice(&nonce),
            Payload {
                msg: session_id.as_bytes(),
                aad: sp_entity_id.as_bytes(),
            },
        )
        .map_err(|_| QidError::Crypto {
            message: "failed to encrypt SAML SessionIndex".into(),
        })?;
    let mut encoded = nonce.to_vec();
    encoded.extend_from_slice(&ciphertext); // Includes the authentication tag.
    Ok(base64::engine::general_purpose::STANDARD.encode(encoded))
}

pub(crate) fn resolve_session_index_for_sp(
    session_index: &str,
    sp_entity_id: &str,
    private_key_pem: &[u8],
) -> Option<String> {
    let encoded = base64::engine::general_purpose::STANDARD
        .decode(session_index)
        .ok()?;
    // At minimum the value contains a 12-byte nonce and a 16-byte GCM tag.
    if encoded.len() < 12 + 16 {
        return None;
    }
    let plaintext = session_index_cipher(private_key_pem)
        .decrypt(
            Nonce::from_slice(&encoded[..12]),
            Payload {
                msg: &encoded[12..],
                aad: sp_entity_id.as_bytes(),
            },
        )
        .ok()?;
    String::from_utf8(plaintext)
        .ok()
        .filter(|id| !id.is_empty())
}
