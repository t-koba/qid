use std::{collections::VecDeque, sync::Mutex};

use md5::{Digest, Md5};
use rustls::crypto::{GetRandomFailed, SecureRandom};

use super::*;

#[derive(Debug)]
struct FixedRandom(Mutex<VecDeque<[u8; SALT_LEN]>>);

impl FixedRandom {
    fn new(salts: impl IntoIterator<Item = [u8; SALT_LEN]>) -> Self {
        Self(Mutex::new(salts.into_iter().collect()))
    }
}

impl SecureRandom for FixedRandom {
    fn fill(&self, bytes: &mut [u8]) -> Result<(), GetRandomFailed> {
        if bytes.len() != SALT_LEN {
            return Err(GetRandomFailed);
        }
        let Some(salt) = self.0.lock().map_err(|_| GetRandomFailed)?.pop_front() else {
            return Err(GetRandomFailed);
        };
        bytes.copy_from_slice(&salt);
        Ok(())
    }
}

#[test]
fn encodes_rfc5216_msk_halves_as_distinct_rfc2548_vendor_keys() {
    let msk = std::array::from_fn(|index| index as u8);
    let secret = b"test-radius-secret";
    let request_authenticator = [0x42; 16];
    // The first two values collide after the RFC-required high bit is set.
    let random = FixedRandom::new([[0x01, 0x02], [0x81, 0x02], [0x03, 0x04]]);

    let attributes = encode_eap_tls_mppe_keys(&msk, secret, &request_authenticator, &random)
        .expect("MPPE attributes");
    assert_eq!(attributes[0].0, attrs::VENDOR_SPECIFIC);
    assert_eq!(attributes[1].0, attrs::VENDOR_SPECIFIC);

    let recv_plaintext = decrypt_attribute(
        &attributes[0].1,
        secret,
        &request_authenticator,
        MS_MPPE_RECV_KEY,
    );
    assert_eq!(recv_plaintext[0], MPPE_KEY_LEN as u8);
    assert_eq!(&recv_plaintext[1..1 + MPPE_KEY_LEN], &msk[..MPPE_KEY_LEN]);
    assert!(
        recv_plaintext[1 + MPPE_KEY_LEN..]
            .iter()
            .all(|byte| *byte == 0)
    );

    let send_plaintext = decrypt_attribute(
        &attributes[1].1,
        secret,
        &request_authenticator,
        MS_MPPE_SEND_KEY,
    );
    assert_eq!(send_plaintext[0], MPPE_KEY_LEN as u8);
    assert_eq!(&send_plaintext[1..1 + MPPE_KEY_LEN], &msk[MPPE_KEY_LEN..]);
    assert!(
        send_plaintext[1 + MPPE_KEY_LEN..]
            .iter()
            .all(|byte| *byte == 0)
    );

    let recv_salt = &attributes[0].1[6..8];
    let send_salt = &attributes[1].1[6..8];
    assert_eq!(recv_salt, &[0x81, 0x02]);
    assert_eq!(send_salt, &[0x83, 0x04]);
    assert_ne!(recv_salt, send_salt);
    assert_ne!(recv_salt[0] & 0x80, 0);
    assert_ne!(send_salt[0] & 0x80, 0);
}

#[test]
fn rejects_missing_secret_and_bounded_random_failure() {
    let msk = [0xA5; 64];
    let request_authenticator = [0x24; 16];
    let random = FixedRandom::new([]);
    assert!(encode_eap_tls_mppe_keys(&msk, &[], &request_authenticator, &random).is_err());
    assert!(encode_eap_tls_mppe_keys(&msk, b"secret", &request_authenticator, &random).is_err());
}

#[test]
fn fails_after_bounded_attempts_to_make_salts_unique() {
    let msk = [0xA5; 64];
    let request_authenticator = [0x24; 16];
    let duplicate = [0x01, 0x02];
    let random = FixedRandom::new(std::iter::repeat_n(duplicate, MAX_SALT_ATTEMPTS + 1));
    assert!(encode_eap_tls_mppe_keys(&msk, b"secret", &request_authenticator, &random).is_err());
}

fn decrypt_attribute(
    attribute: &[u8],
    shared_secret: &[u8],
    request_authenticator: &[u8; 16],
    expected_type: u8,
) -> Vec<u8> {
    assert_eq!(attribute.len(), 4 + 2 + SALT_LEN + 3 * BLOCK_LEN);
    assert_eq!(
        u32::from_be_bytes(attribute[..4].try_into().expect("vendor id")),
        311
    );
    assert_eq!(attribute[4], expected_type);
    assert_eq!(usize::from(attribute[5]), attribute.len() - 4);
    let salt = &attribute[6..8];
    assert_ne!(salt[0] & 0x80, 0);
    let ciphertext = &attribute[8..];
    assert_eq!(ciphertext.len() % BLOCK_LEN, 0);

    let mut plaintext = Vec::with_capacity(ciphertext.len());
    for (index, block) in ciphertext.chunks_exact(BLOCK_LEN).enumerate() {
        let mut digest = Md5::new();
        digest.update(shared_secret);
        if index == 0 {
            digest.update(request_authenticator);
            digest.update(salt);
        } else {
            digest.update(&ciphertext[(index - 1) * BLOCK_LEN..index * BLOCK_LEN]);
        }
        let mask: [u8; BLOCK_LEN] = digest.finalize().into();
        plaintext.extend(block.iter().zip(mask).map(|(cipher, mask)| cipher ^ mask));
    }
    plaintext
}
