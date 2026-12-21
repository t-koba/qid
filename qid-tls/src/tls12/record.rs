//! RFC 5246 §6.2.3.3 AES-128-GCM record protection for the TLS 1.2 profile.
//!
//! This is pure record encoding/decoding on caller-supplied bytes: no sockets,
//! listener, handshake state machine or rustls configuration lives here. The
//! outer record type is unchanged by protection; in particular an encrypted
//! Finished record still has outer type `HANDSHAKE`, not `APPLICATION_DATA`.
//! The `TLSCiphertext.length` field counts the explicit nonce, ciphertext and
//! tag together (40 bytes for the 16-byte plaintext vector below).
//!
//! Sequence numbers belong to a connection state, so the caller must reset the
//! matching direction exactly when new keys become active after a
//! ChangeCipherSpec (see [`RecordProtector::reset_read_sequence`] and
//! [`RecordProtector::reset_write_sequence`]).

use aes_gcm::Aes128Gcm;
use aes_gcm::aead::{Aead, KeyInit, Payload};
use zeroize::Zeroizing;

use super::{KeyBlock, Tls12Error};

/// RFC 5246 §6.2.1 `ContentType.change_cipher_spec`.
pub const CHANGE_CIPHER_SPEC: u8 = 0x14;
/// RFC 5246 §6.2.1 `ContentType.alert`.
pub const ALERT: u8 = 0x15;
/// RFC 5246 §6.2.1 `ContentType.handshake`.
pub const HANDSHAKE: u8 = 0x16;
/// RFC 5246 §6.2.1 `ContentType.application_data`.
pub const APPLICATION_DATA: u8 = 0x17;
/// Record protocol version used by this TLS 1.2 profile (RFC 5246 §6.2.1).
pub const RECORD_VERSION: [u8; 2] = [0x03, 0x03];

/// The single valid ChangeCipherSpec record: `change_cipher_spec(1)` with
/// payload `enum { change_cipher_spec(1), (255) }`.
pub const CCS_RECORD: [u8; 6] = [0x14, 0x03, 0x03, 0x00, 0x01, 0x01];

const HEADER_LEN: usize = 5;
const FIXED_IV_LEN: usize = 4;
const EXPLICIT_NONCE_LEN: usize = 8;
const TAG_LEN: usize = 16;
// seq_num(8) || type(1) || version(2) || length(2), RFC 5246 §6.2.3.3.
const AAD_LEN: usize = 8 + 1 + 2 + 2;
// RFC 5246 §6.2.1 and §6.2.3.3: 2^14 fragment and 2^14+2048 ciphertext;
// the AEAD expansion of any permitted cipher is at most 1024 octets.
const MAX_PLAINTEXT: usize = 1 << 14;
const MAX_CIPHERTEXT: usize = (1 << 14) + 2048;
const MIN_CIPHERTEXT: usize = EXPLICIT_NONCE_LEN + TAG_LEN;

/// Parse one plaintext ChangeCipherSpec record. It is never protected.
pub fn parse_ccs(record: &[u8]) -> Result<(), Tls12Error> {
    if record == CCS_RECORD.as_slice() {
        Ok(())
    } else {
        Err(Tls12Error::InvalidChangeCipherSpec)
    }
}

/// Read/write keys, implicit nonces and sequence numbers for one connection
/// direction pair.
///
/// [`RecordProtector::new`] builds the server side: reads use the client keys
/// and writes use the server keys. A client-side instance swaps the two fields
/// of the `KeyBlock` before construction. The caller owns key installation and
/// must reset the affected sequence number when a ChangeCipherSpec activates
/// new keys; resetting while reusing old keys would repeat AEAD nonces.
pub struct RecordProtector {
    read_key: Zeroizing<[u8; 16]>,
    write_key: Zeroizing<[u8; 16]>,
    read_iv: [u8; FIXED_IV_LEN],
    write_iv: [u8; FIXED_IV_LEN],
    // `None` means exhausted, so no sequence can ever be repeated.
    read_sequence: Option<u64>,
    write_sequence: Option<u64>,
}

impl RecordProtector {
    /// Construct the server-side record state from the negotiated key block.
    pub fn new(client_to_server: &KeyBlock) -> Self {
        Self {
            read_key: Zeroizing::new(client_to_server.client_write_key),
            write_key: Zeroizing::new(client_to_server.server_write_key),
            read_iv: client_to_server.client_write_iv,
            write_iv: client_to_server.server_write_iv,
            read_sequence: Some(0),
            write_sequence: Some(0),
        }
    }

    /// Start the read sequence at zero. Call only when fresh read keys become
    /// active after a ChangeCipherSpec, never to continue with old keys.
    pub fn reset_read_sequence(&mut self) {
        self.read_sequence = Some(0);
    }

    /// Start the write sequence at zero. Call only when fresh write keys become
    /// active after a ChangeCipherSpec, never to continue with old keys.
    pub fn reset_write_sequence(&mut self) {
        self.write_sequence = Some(0);
    }

    /// Protect one fragment with the 8-byte big-endian write sequence number
    /// as explicit nonce (RFC 5246 §6.2.3.3). RFC 9325 §7.2.1 recommends
    /// sequence-number nonces; random explicit nonces give only about a
    /// 2^24.5-record confidentiality ceiling per key (RFC 9325 §4.4). That is
    /// a documented bound, not a runtime cap. The returned `TLSCiphertext`
    /// includes its five-byte header.
    pub fn protect(&mut self, content_type: u8, plaintext: &[u8]) -> Result<Vec<u8>, Tls12Error> {
        let sequence = self.peek_write_sequence()?;
        let mut explicit_nonce = Zeroizing::new([0u8; EXPLICIT_NONCE_LEN]);
        explicit_nonce.copy_from_slice(&sequence.to_be_bytes());
        self.protect_with_nonce(content_type, plaintext, &explicit_nonce)
    }

    /// Protect one fragment with a caller-supplied explicit nonce. Intended
    /// for deterministic tests; callers must never reuse a nonce under one key.
    pub fn protect_with_nonce(
        &mut self,
        content_type: u8,
        plaintext: &[u8],
        explicit_nonce: &[u8; EXPLICIT_NONCE_LEN],
    ) -> Result<Vec<u8>, Tls12Error> {
        check_content_type(content_type)?;
        if content_type == HANDSHAKE && plaintext.is_empty() {
            return Err(Tls12Error::EmptyFragment);
        }
        if plaintext.len() > MAX_PLAINTEXT {
            return Err(Tls12Error::RecordTooLarge);
        }
        let sequence = self.next_write_sequence()?;
        let aad = build_aad(sequence, content_type, plaintext.len())?;
        let nonce = build_nonce(&self.write_iv, explicit_nonce);
        let cipher = Aes128Gcm::new((&*self.write_key).into());
        let encrypted = Zeroizing::new(
            cipher
                .encrypt(
                    (&*nonce).into(),
                    Payload {
                        msg: plaintext,
                        aad: &aad[..],
                    },
                )
                .map_err(|_| Tls12Error::RecordProtectionFailed)?,
        );
        let body_len = EXPLICIT_NONCE_LEN + encrypted.len();
        let length = u16::try_from(body_len).map_err(|_| Tls12Error::RecordTooLarge)?;
        if body_len > MAX_CIPHERTEXT {
            return Err(Tls12Error::RecordTooLarge);
        }

        let mut record = Vec::with_capacity(HEADER_LEN + body_len);
        record.extend_from_slice(&[content_type, RECORD_VERSION[0], RECORD_VERSION[1]]);
        record.extend_from_slice(&length.to_be_bytes());
        record.extend_from_slice(explicit_nonce);
        record.extend_from_slice(&encrypted);
        self.write_sequence = Some(sequence + 1);
        Ok(record)
    }

    /// Authenticate and decrypt exactly one `TLSCiphertext`. The read sequence
    /// advances only after the AEAD tag has been verified; rejected records
    /// leave it unchanged.
    pub fn open(&mut self, record: &[u8]) -> Result<(u8, Vec<u8>), Tls12Error> {
        let (header, body) = record
            .split_at_checked(HEADER_LEN)
            .ok_or(Tls12Error::TruncatedRecord)?;
        if header[1..3] != RECORD_VERSION {
            return Err(Tls12Error::InvalidRecordVersion);
        }
        let content_type = header[0];
        check_content_type(content_type)?;
        let length = usize::from(u16::from_be_bytes([header[3], header[4]]));
        if length != body.len() || !(MIN_CIPHERTEXT..=MAX_CIPHERTEXT).contains(&length) {
            return Err(Tls12Error::InvalidCiphertext);
        }
        let plaintext_len = length - MIN_CIPHERTEXT;
        if plaintext_len > MAX_PLAINTEXT {
            return Err(Tls12Error::RecordTooLarge);
        }

        let sequence = self.next_read_sequence()?;
        let aad = build_aad(sequence, content_type, plaintext_len)?;
        let (explicit_nonce, tagged) = body
            .split_at_checked(EXPLICIT_NONCE_LEN)
            .ok_or(Tls12Error::InvalidCiphertext)?;
        let explicit_nonce: &[u8; EXPLICIT_NONCE_LEN] = explicit_nonce
            .try_into()
            .map_err(|_| Tls12Error::InvalidCiphertext)?;
        let nonce = build_nonce(&self.read_iv, explicit_nonce);
        let cipher = Aes128Gcm::new((&*self.read_key).into());
        let plaintext = Zeroizing::new(
            cipher
                .decrypt(
                    (&*nonce).into(),
                    Payload {
                        msg: tagged,
                        aad: &aad[..],
                    },
                )
                .map_err(|_| Tls12Error::AuthenticationFailed)?,
        );
        if content_type == HANDSHAKE && plaintext.is_empty() {
            return Err(Tls12Error::EmptyFragment);
        }
        self.read_sequence = Some(sequence + 1);
        Ok((content_type, plaintext.to_vec()))
    }

    fn next_read_sequence(&mut self) -> Result<u64, Tls12Error> {
        match self.read_sequence {
            Some(sequence) if sequence < u64::MAX => Ok(sequence),
            _ => {
                self.read_sequence = None;
                Err(Tls12Error::SequenceExhausted)
            }
        }
    }

    // Peek without consuming: `protect_with_nonce` performs the increment.
    fn peek_write_sequence(&mut self) -> Result<u64, Tls12Error> {
        match self.write_sequence {
            Some(sequence) if sequence < u64::MAX => Ok(sequence),
            _ => {
                self.write_sequence = None;
                Err(Tls12Error::SequenceExhausted)
            }
        }
    }

    fn next_write_sequence(&mut self) -> Result<u64, Tls12Error> {
        match self.write_sequence {
            Some(sequence) if sequence < u64::MAX => Ok(sequence),
            _ => {
                self.write_sequence = None;
                Err(Tls12Error::SequenceExhausted)
            }
        }
    }
}

fn check_content_type(content_type: u8) -> Result<(), Tls12Error> {
    match content_type {
        HANDSHAKE | ALERT | APPLICATION_DATA => Ok(()),
        // CCS and unknown types are never protected in this profile.
        _ => Err(Tls12Error::UnexpectedContentType),
    }
}

fn build_aad(
    sequence: u64,
    content_type: u8,
    plaintext_len: usize,
) -> Result<Zeroizing<[u8; AAD_LEN]>, Tls12Error> {
    let length = u16::try_from(plaintext_len).map_err(|_| Tls12Error::RecordTooLarge)?;
    let mut aad = Zeroizing::new([0u8; AAD_LEN]);
    aad[..8].copy_from_slice(&sequence.to_be_bytes());
    aad[8] = content_type;
    aad[9..11].copy_from_slice(&RECORD_VERSION);
    aad[11..].copy_from_slice(&length.to_be_bytes());
    Ok(aad)
}

fn build_nonce(
    fixed_iv: &[u8; FIXED_IV_LEN],
    explicit_nonce: &[u8; EXPLICIT_NONCE_LEN],
) -> Zeroizing<[u8; FIXED_IV_LEN + EXPLICIT_NONCE_LEN]> {
    let mut nonce = Zeroizing::new([0u8; FIXED_IV_LEN + EXPLICIT_NONCE_LEN]);
    nonce[..FIXED_IV_LEN].copy_from_slice(fixed_iv);
    nonce[FIXED_IV_LEN..].copy_from_slice(explicit_nonce);
    nonce
}

#[cfg(test)]
#[path = "record/tests.rs"]
mod tests;
