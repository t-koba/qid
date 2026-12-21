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
