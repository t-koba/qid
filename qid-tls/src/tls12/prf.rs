//! TLS 1.2 key derivation for the narrow ECDHE-ECDSA-AES128-GCM-SHA256 profile.
//!
//! Pure computation: no records, sockets, cipher state or handshake control
//! flow lives here. Every secret buffer is zeroized on scope exit.

use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, Zeroizing};

type HmacSha256 = Hmac<Sha256>;

fn hmac_sha256(secret: &[u8], data: &[u8]) -> [u8; 32] {
    // HMAC accepts keys of any length; a length error is not representable.
    let Ok(mut mac) = HmacSha256::new_from_slice(secret) else {
        unreachable!("HMAC-SHA256 accepts keys of any length");
    };
    mac.update(data);
    mac.finalize().into_bytes().into()
}

/// RFC 5246 §5 HMAC-SHA256 `P_hash(secret, label + seed)`.
///
/// `A(1) = HMAC(secret, label || seed)`, `P(i) = HMAC(secret, A(i) || label ||
/// seed)` and `A(i+1) = HMAC(secret, A(i))`; output is truncated to `out`.
pub fn tls12_prf(out: &mut [u8], secret: &[u8], label: &[u8], seed: &[u8]) {
    let mut label_seed = Zeroizing::new(Vec::with_capacity(label.len() + seed.len()));
    label_seed.extend_from_slice(label);
    label_seed.extend_from_slice(seed);

    let mut a = Zeroizing::new(hmac_sha256(secret, &label_seed));
    let mut offset = 0;
    while offset < out.len() {
        let mut input = Zeroizing::new(Vec::with_capacity(a.len() + label_seed.len()));
        input.extend_from_slice(&a[..]);
        input.extend_from_slice(&label_seed);
        let block = Zeroizing::new(hmac_sha256(secret, &input));
        let len = (out.len() - offset).min(block.len());
        out[offset..offset + len].copy_from_slice(&block[..len]);
        offset += len;
        let next = Zeroizing::new(hmac_sha256(secret, &a[..]));
        a.copy_from_slice(&next[..]);
    }
}

/// RFC 5246 §7.4.9 master secret. With RFC 7627 EMS the seed is the
/// caller-supplied RFC 7627 §3 session hash of the framed transcript from
/// ClientHello through ClientKeyExchange inclusive, not the two randoms and
/// not just ClientHello and ServerHello.
pub fn master_secret(
    pms: &[u8; 32],
    client_random: &[u8; 32],
    server_random: &[u8; 32],
    ems_seed: Option<&[u8; 32]>,
) -> [u8; 48] {
    let mut master = Zeroizing::new([0u8; 48]);
    match ems_seed {
        Some(session_hash) => tls12_prf(
            &mut master[..],
            pms,
            b"extended master secret",
            session_hash,
        ),
        None => {
            let mut seed = Zeroizing::new(Vec::with_capacity(64));
            seed.extend_from_slice(client_random);
            seed.extend_from_slice(server_random);
            tls12_prf(&mut master[..], pms, b"master secret", &seed);
        }
    }
    *master
}

/// RFC 5246 §6.3 key block for AEAD with zero-length MAC keys: two 16-byte
/// AES-128 keys followed by two 4-byte implicit nonces.
#[derive(Clone, Default, Eq, PartialEq, Zeroize)]
pub struct KeyBlock {
    pub client_write_key: [u8; 16],
    pub server_write_key: [u8; 16],
    pub client_write_iv: [u8; 4],
    pub server_write_iv: [u8; 4],
}

impl Drop for KeyBlock {
    fn drop(&mut self) {
        self.zeroize();
    }
}

/// RFC 5246 §6.3: `PRF(master_secret, "key expansion", server_random ||
/// client_random)`. The seed order is the reverse of `master_secret`.
pub fn key_block(
    master: &[u8; 48],
    server_random: &[u8; 32],
    client_random: &[u8; 32],
) -> KeyBlock {
    let mut seed = Zeroizing::new(Vec::with_capacity(64));
    seed.extend_from_slice(server_random);
    seed.extend_from_slice(client_random);
    let mut material = Zeroizing::new([0u8; 40]);
    tls12_prf(&mut material[..], master, b"key expansion", &seed);

    let mut block = KeyBlock::default();
    block.client_write_key.copy_from_slice(&material[..16]);
    block.server_write_key.copy_from_slice(&material[16..32]);
    block.client_write_iv.copy_from_slice(&material[32..36]);
    block.server_write_iv.copy_from_slice(&material[36..40]);
    block
}

/// RFC 5246 §7.4.9 `verify_data` for one role's Finished message.
pub fn verify_data(master: &[u8; 48], transcript_sha256: &[u8; 32], label: &[u8]) -> [u8; 12] {
    let mut out = Zeroizing::new([0u8; 12]);
    tls12_prf(&mut out[..], master, label, transcript_sha256);
    *out
}

/// RFC 7627 §5.1.1 full-handshake session hash: SHA-256 over the framed
/// handshake transcript from ClientHello through ClientKeyExchange, inclusive.
/// The caller supplies those exact bytes; this function only hashes them.
pub fn ems_session_hash(handshake_messages_through_cke: &[u8]) -> [u8; 32] {
    Sha256::digest(handshake_messages_through_cke).into()
}

#[cfg(test)]
#[path = "prf/tests.rs"]
mod tests;
