//! Helpers shared by the TLS unit-test modules.

use p256::SecretKey;
use p256::pkcs8::EncodePublicKey;

/// Encode a TLS extension: type, length and body.
pub(crate) fn extension(ext_type: u16, data: &[u8]) -> Vec<u8> {
    let mut encoded = Vec::with_capacity(4 + data.len());
    encoded.extend_from_slice(&ext_type.to_be_bytes());
    encoded.extend_from_slice(
        &u16::try_from(data.len())
            .expect("extension body fits u16")
            .to_be_bytes(),
    );
    encoded.extend_from_slice(data);
    encoded
}

/// DER SubjectPublicKeyInfo for a P-256 key.
pub(crate) fn p256_spki(key: &SecretKey) -> Vec<u8> {
    key.public_key()
        .to_public_key_der()
        .expect("encode P-256 SPKI")
        .as_bytes()
        .to_vec()
}
