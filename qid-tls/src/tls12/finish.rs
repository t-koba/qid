//! Offline completion of the narrow TLS 1.2 server handshake: ECDHE secret,
//! Finished verification and the server's Finished message.
//!
//! This module derives key material and checks handshake bytes only. It does
//! not encrypt records, touch sockets, install a listener or change another
//! TLS stack. ChangeCipherSpec records are the caller's responsibility.

use super::Tls12Error;
use super::flight::ServerFirstFlight;
use super::prf::{KeyBlock, ems_session_hash, key_block, master_secret, verify_data};
use super::status::wrap_handshake_message;
use p256::{PublicKey, SecretKey, ecdh::diffie_hellman};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

const SERVER_HELLO: u8 = 2;
const CLIENT_KEY_EXCHANGE: u8 = 16;
const FINISHED: u8 = 20;
const UNCOMPRESSED_POINT_LEN: usize = 65;

/// RFC 4492 §5.10: the X coordinate of ECDHE shared point as the 32-byte
/// pre-master secret. Only the fixed P-256 uncompressed point is accepted.
pub fn ecdh_pre_master(secret: &SecretKey, peer_point: &[u8]) -> Result<[u8; 32], Tls12Error> {
    if peer_point.len() != UNCOMPRESSED_POINT_LEN || peer_point[0] != 0x04 {
        return Err(Tls12Error::InvalidEcdhePoint);
    }
    let public =
        PublicKey::from_sec1_bytes(peer_point).map_err(|_| Tls12Error::InvalidEcdhePoint)?;
    let shared = diffie_hellman(secret.to_nonzero_scalar(), public.as_affine());
    let mut pms = [0u8; 32];
    pms.copy_from_slice(shared.raw_secret_bytes());
    Ok(pms)
}

/// RFC 5246 §7.4.6 `ClientKeyExchange`: an `opaque point<1..2^8-1>` whose
/// single point must be exactly 65 uncompressed P-256 bytes.
pub fn parse_client_key_exchange(body: &[u8]) -> Result<&[u8], Tls12Error> {
    match body.first().copied() {
        Some(len)
            if len as usize == UNCOMPRESSED_POINT_LEN
                && body.len() == UNCOMPRESSED_POINT_LEN + 1 =>
        {
            Ok(&body[1..])
        }
        _ => Err(Tls12Error::InvalidClientKeyExchange),
    }
}

/// Check a framed handshake message's type and exact body length, returning
/// its body. Reassembly of record fragments belongs to the caller.
fn framed_body(message: &[u8], msg_type: u8, error: Tls12Error) -> Result<&[u8], Tls12Error> {
    if message.len() < 4 || message[0] != msg_type {
        return Err(error);
    }
    let body_len = u32::from_be_bytes([0, message[1], message[2], message[3]]) as usize;
    if body_len != message.len() - 4 {
        return Err(error);
    }
    Ok(&message[4..])
}

/// Derive the master secret and key block shared by handshake completion
/// and early read-key installation. The flight and the ClientKeyExchange are
/// validated before any key material is returned.
#[allow(clippy::too_many_arguments)]
pub(crate) fn derive_handshake_keys(
    flight: &ServerFirstFlight,
    client_hello_message: &[u8],
    client_key_exchange_message: &[u8],
    client_key_exchange_body: &[u8],
    ecdhe_secret: &SecretKey,
    client_random: &[u8; 32],
    server_random: &[u8; 32],
    ems_negotiated: bool,
) -> Result<(Zeroizing<[u8; 48]>, KeyBlock), Tls12Error> {
    if flight.messages.first().map(|message| message.msg_type) != Some(SERVER_HELLO)
        || !flight.transcript.starts_with(client_hello_message)
    {
        return Err(Tls12Error::InvalidServerFirstFlight);
    }
    let peer_point = parse_client_key_exchange(client_key_exchange_body)?;
    let pms = Zeroizing::new(ecdh_pre_master(ecdhe_secret, peer_point)?);
    let ems_seed = if ems_negotiated {
        let mut transcript = flight.transcript.clone();
        transcript.extend_from_slice(client_key_exchange_message);
        Some(ems_session_hash(&transcript))
    } else {
        None
    };
    let master = Zeroizing::new(master_secret(
        &pms,
        client_random,
        server_random,
        ems_seed.as_ref(),
    ));
    let keys = key_block(&master, server_random, client_random);
    Ok((master, keys))
}

/// The derived results of a completed offline server handshake.
pub struct FinishedResult {
    /// Framed `Finished` handshake message (type 20, u24 length 12, verify_data).
    pub server_finished_message: Vec<u8>,
    /// RFC 5246 §7.4.9 master secret, with EMS when negotiated. Callers own
    /// this value and should wipe it when no longer needed.
    pub master_secret: [u8; 48],
    /// AEAD keys and implicit nonces; no record state is created here.
    pub key_block: KeyBlock,
}

/// Verify the client's Finished and produce the server's Finished.
///
/// `flight.transcript` holds the raw ClientHello plus the framed messages
/// emitted in `flight.messages`; the two Finished hashes extend those exact
/// bytes with the framed ClientKeyExchange and client Finished messages. When
/// `ems_negotiated` is true, the RFC 7627 session hash covers the framed
/// transcript through the client's ClientKeyExchange.
///
/// The flight is never mutated. Callers send ChangeCipherSpec records and do
/// any record encryption outside this function.
// Each handshake input stays a separate argument so callers must supply the
// exact bytes used by each transcript hash; the signature is part of the API.
#[allow(clippy::too_many_arguments)]
pub fn complete_server_handshake(
    flight: &ServerFirstFlight,
    client_hello_message: &[u8],
    client_key_exchange_message: &[u8],
    client_finished_message: &[u8],
    ecdhe_secret: &SecretKey,
    client_random: &[u8; 32],
    server_random: &[u8; 32],
    ems_negotiated: bool,
) -> Result<FinishedResult, Tls12Error> {
    let cke_body = framed_body(
        client_key_exchange_message,
        CLIENT_KEY_EXCHANGE,
        Tls12Error::InvalidClientKeyExchange,
    )?;
    let (master, keys) = derive_handshake_keys(
        flight,
        client_hello_message,
        client_key_exchange_message,
        cke_body,
        ecdhe_secret,
        client_random,
        server_random,
        ems_negotiated,
    )?;

    let finished_body = framed_body(
        client_finished_message,
        FINISHED,
        Tls12Error::InvalidFinishedMessage,
    )?;
    if finished_body.len() != 12 {
        return Err(Tls12Error::InvalidFinishedMessage);
    }
    let mut client_hash = Sha256::new();
    client_hash.update(&flight.transcript);
    client_hash.update(client_key_exchange_message);
    let client_digest: [u8; 32] = client_hash.finalize().into();
    let expected = verify_data(&master, &client_digest, b"client finished");
    if expected.as_slice().ct_eq(finished_body).unwrap_u8() != 1 {
        return Err(Tls12Error::FinishedVerifyFailed);
    }

    let mut server_hash = Sha256::new();
    server_hash.update(&flight.transcript);
    server_hash.update(client_key_exchange_message);
    server_hash.update(client_finished_message);
    let server_digest: [u8; 32] = server_hash.finalize().into();
    let server_verify = verify_data(&master, &server_digest, b"server finished");
    let server_finished_message = wrap_handshake_message(FINISHED, &server_verify)?;

    Ok(FinishedResult {
        server_finished_message,
        master_secret: *master,
        key_block: keys,
    })
}

#[cfg(test)]
#[path = "finish/tests.rs"]
mod tests;
