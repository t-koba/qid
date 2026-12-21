//! Offline TLS 1.2 server first flight encoding: no key schedule, no I/O.
//!
//! Fixed profile: TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256 (0xC02B), P-256,
//! null compression and ecdsa_secp256r1_sha256 (0x0403). This module produces
//! bytes and a transcript hash only; it never installs a listener or changes
//! another TLS stack's configuration.

use super::status::{
    build_certificate_status_multi, select_status_request, wrap_handshake_message,
};
use super::wire::{ClientHello, Extension, HandshakeMessage, Reader, parse_client_hello};
use super::{
    CERTIFICATE_STATUS, MAX_U16, MAX_U24, OcspResponse, STATUS_REQUEST_V2_ACK, Tls12Error,
    u24_bytes,
};
use p256::{
    SecretKey,
    ecdsa::{Signature, SigningKey, signature::hazmat::PrehashSigner},
    elliptic_curve::sec1::ToSec1Point,
};
use sha2::{Digest, Sha256};

const SERVER_VERSION: [u8; 2] = [0x03, 0x03];
const CIPHER_SUITE: u16 = 0xC02B;
const NAMED_CURVE: u16 = 0x0017;
const HASH_SHA256: u8 = 0x04;
const SIGNATURE_ECDSA: u8 = 0x03;

const EXT_SUPPORTED_GROUPS: u16 = 10;
const EXT_EC_POINT_FORMATS: u16 = 11;
const EXT_SIGNATURE_ALGORITHMS: u16 = 13;
const EXT_EXTENDED_MASTER_SECRET: u16 = 0x0017;
const EXT_RENEGOTIATION_INFO: u16 = 0xff01;

const CLIENT_HELLO: u8 = 1;
const SERVER_HELLO: u8 = 2;
const CERTIFICATE: u8 = 11;
const SERVER_KEY_EXCHANGE: u8 = 12;
const SERVER_HELLO_DONE: u8 = 14;

/// Caller-supplied material for one TLS 1.2 server first flight.
///
/// `client_hello_message` is the complete ClientHello including its original
/// four-byte handshake header; those exact bytes enter the transcript.
pub struct ServerFirstFlightInput<'a> {
    pub client_hello_message: &'a [u8],
    pub server_random: [u8; 32],
    pub certificates: &'a [&'a [u8]],
    pub ocsp_responses: &'a [OcspResponse<'a>],
    pub ecdhe_secret: &'a SecretKey,
    pub signing_key: &'a SigningKey,
}

/// The encoded first flight and the transcript through ServerHelloDone.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ServerFirstFlight {
    pub messages: Vec<HandshakeMessage>,
    /// Exact bytes hashed by `transcript_sha256`: the framed ClientHello
    /// followed by the framed emitted messages in order.
    pub transcript: Vec<u8>,
    pub transcript_sha256: [u8; 32],
    pub selected_ocsp_multi: bool,
}

/// Validate the ClientHello against the fixed profile and encode the server
/// first flight, including the RFC 6961 multi-status message when selected.
///
/// No key derivation or Finished verification is performed here.
pub fn build_server_first_flight(
    input: &ServerFirstFlightInput<'_>,
) -> Result<ServerFirstFlight, Tls12Error> {
    let client = parse_client_hello_message(input.client_hello_message)?;
    validate_client_profile(&client)?;
    let status = select_status_request(&client.extensions)?;
    // Only acknowledge and emit RFC 6961 stapling when there is actually a
    // staple to send. An empty response list (or one of only Missing slots)
    // means stapling is disabled; acknowledging ocsp_multi then would commit
    // us to a CertificateStatus message that the encoder rejects, failing an
    // otherwise compatible handshake. Any Der slot counts as available data;
    // build_certificate_status_multi still validates its bytes (empty Der
    // fails closed) and chain ordering.
    let ocsp_multi_selected = status.ocsp_multi_usable
        && input
            .ocsp_responses
            .iter()
            .any(|response| matches!(response, OcspResponse::Der(_)));

    let mut messages = Vec::with_capacity(5);
    messages.push(HandshakeMessage {
        msg_type: SERVER_HELLO,
        body: build_server_hello(&client.extensions, input.server_random, ocsp_multi_selected)?,
    });
    messages.push(HandshakeMessage {
        msg_type: CERTIFICATE,
        body: build_certificate(input.certificates)?,
    });
    if ocsp_multi_selected {
        let body = build_certificate_status_multi(input.certificates.len(), input.ocsp_responses)?;
        messages.push(HandshakeMessage {
            msg_type: CERTIFICATE_STATUS,
            body,
        });
    }

    let params = server_ecdh_params(input.ecdhe_secret)?;
    let signature = sign_server_key_exchange(
        client.random,
        &input.server_random,
        &params,
        input.signing_key,
    )?;
    let mut ske_body = params;
    ske_body.extend_from_slice(&[HASH_SHA256, SIGNATURE_ECDSA]);
    ske_body.extend_from_slice(
        &u16::try_from(signature.len())
            .map_err(|_| Tls12Error::InvalidSignature)?
            .to_be_bytes(),
    );
    ske_body.extend_from_slice(&signature);
    messages.push(HandshakeMessage {
        msg_type: SERVER_KEY_EXCHANGE,
        body: ske_body,
    });
    messages.push(HandshakeMessage {
        msg_type: SERVER_HELLO_DONE,
        body: Vec::new(),
    });

    let mut transcript = Vec::with_capacity(4 + input.client_hello_message.len());
    transcript.extend_from_slice(input.client_hello_message);
    for message in &messages {
        transcript.extend_from_slice(&wrap_handshake_message(message.msg_type, &message.body)?);
    }
    Ok(ServerFirstFlight {
        messages,
        transcript_sha256: Sha256::digest(&transcript).into(),
        transcript,
        selected_ocsp_multi: ocsp_multi_selected,
    })
}

/// Check the full message framing before hashing it into the transcript.
fn parse_client_hello_message(message: &[u8]) -> Result<ClientHello<'_>, Tls12Error> {
    if message.len() < 4 || message[0] != CLIENT_HELLO {
        return Err(Tls12Error::InvalidClientHelloMessage);
    }
    let body_len = u32::from_be_bytes([0, message[1], message[2], message[3]]) as usize;
    if body_len != message.len() - 4 {
        return Err(Tls12Error::InvalidClientHelloMessage);
    }
    parse_client_hello(&message[4..])
}

fn validate_client_profile(client: &ClientHello<'_>) -> Result<(), Tls12Error> {
    if client.legacy_version != SERVER_VERSION {
        return Err(Tls12Error::UnsupportedVersion);
    }
    if !client.cipher_suites.contains(&CIPHER_SUITE) {
        return Err(Tls12Error::UnsupportedCipherSuite);
    }
    if !client.compression_methods.contains(&0) {
        return Err(Tls12Error::UnsupportedCompressionMethod);
    }
    for extension in &client.extensions {
        match extension.ext_type {
            EXT_SUPPORTED_GROUPS => validate_supported_groups(extension.data)?,
            EXT_EC_POINT_FORMATS => validate_point_formats(extension.data)?,
            EXT_SIGNATURE_ALGORITHMS => validate_signature_algorithms(extension.data)?,
            _ => {}
        }
    }
    Ok(())
}

fn validate_supported_groups(data: &[u8]) -> Result<(), Tls12Error> {
    let mut reader = Reader::new(data);
    let len = reader.u16(Tls12Error::InvalidSupportedGroups)?;
    let groups = reader.take(len, Tls12Error::InvalidSupportedGroups)?;
    reader.finish(Tls12Error::InvalidSupportedGroups)?;
    if groups.is_empty() || groups.len() % 2 != 0 {
        return Err(Tls12Error::InvalidSupportedGroups);
    }
    let supported = groups
        .chunks_exact(2)
        .any(|pair| u16::from_be_bytes([pair[0], pair[1]]) == NAMED_CURVE);
    if supported {
        Ok(())
    } else {
        Err(Tls12Error::UnsupportedNamedCurve)
    }
}

fn validate_point_formats(data: &[u8]) -> Result<(), Tls12Error> {
    let mut reader = Reader::new(data);
    let formats = reader.vector_u8(1, u8::MAX as usize, Tls12Error::InvalidEcPointFormats)?;
    reader.finish(Tls12Error::InvalidEcPointFormats)?;
    if formats.contains(&0) {
        Ok(())
    } else {
        Err(Tls12Error::UnsupportedPointFormat)
    }
}

fn validate_signature_algorithms(data: &[u8]) -> Result<(), Tls12Error> {
    let mut reader = Reader::new(data);
    let schemes = reader.vector_u16(2, MAX_U16, Tls12Error::InvalidSignatureAlgorithms)?;
    reader.finish(Tls12Error::InvalidSignatureAlgorithms)?;
    if schemes.len() % 2 != 0 {
        return Err(Tls12Error::InvalidSignatureAlgorithms);
    }
    let supported = schemes
        .chunks_exact(2)
        .any(|pair| pair == [HASH_SHA256, SIGNATURE_ECDSA]);
    if supported {
        Ok(())
    } else {
        Err(Tls12Error::UnsupportedSignatureScheme)
    }
}

fn build_server_hello(
    client_extensions: &[Extension<'_>],
    server_random: [u8; 32],
    ocsp_multi: bool,
) -> Result<Vec<u8>, Tls12Error> {
    let mut extensions = Vec::new();
    if ocsp_multi {
        extensions.extend_from_slice(&STATUS_REQUEST_V2_ACK);
    }
    if client_extensions
        .iter()
        .any(|extension| extension.ext_type == EXT_EXTENDED_MASTER_SECRET)
    {
        push_extension(&mut extensions, EXT_EXTENDED_MASTER_SECRET, &[])?;
    }
    if let Some(renegotiation) = client_extensions
        .iter()
        .find(|extension| extension.ext_type == EXT_RENEGOTIATION_INFO)
    {
        push_extension(&mut extensions, EXT_RENEGOTIATION_INFO, renegotiation.data)?;
    }

    let mut body = Vec::with_capacity(2 + 32 + 1 + 2 + 1 + 2 + extensions.len());
    body.extend_from_slice(&SERVER_VERSION);
    body.extend_from_slice(&server_random);
    body.push(0); // empty legacy_session_id
    body.extend_from_slice(&CIPHER_SUITE.to_be_bytes());
    body.push(0); // null compression
    body.extend_from_slice(
        &u16::try_from(extensions.len())
            .map_err(|_| Tls12Error::InvalidExtensions)?
            .to_be_bytes(),
    );
    body.extend_from_slice(&extensions);
    Ok(body)
}

fn push_extension(block: &mut Vec<u8>, ext_type: u16, data: &[u8]) -> Result<(), Tls12Error> {
    let len = u16::try_from(data.len()).map_err(|_| Tls12Error::InvalidExtensions)?;
    block.extend_from_slice(&ext_type.to_be_bytes());
    block.extend_from_slice(&len.to_be_bytes());
    block.extend_from_slice(data);
    Ok(())
}

fn build_certificate(certificates: &[&[u8]]) -> Result<Vec<u8>, Tls12Error> {
    let mut list_len = 0usize;
    for der in certificates {
        if der.len() > MAX_U24 {
            return Err(Tls12Error::InvalidCertificateList);
        }
        list_len = list_len
            .checked_add(3)
            .and_then(|sum| sum.checked_add(der.len()))
            .ok_or(Tls12Error::InvalidCertificateList)?;
        if list_len > MAX_U24 {
            return Err(Tls12Error::InvalidCertificateList);
        }
    }
    let mut body = Vec::with_capacity(3 + list_len);
    body.extend_from_slice(&u24_bytes(list_len));
    for der in certificates {
        body.extend_from_slice(&u24_bytes(der.len()));
        body.extend_from_slice(der);
    }
    Ok(body)
}

/// RFC 4492 §5.4 `ServerKeyExchange` EC parameters: named_curve, P-256,
/// then the 65-byte uncompressed SEC1 point as a u8-length vector.
fn server_ecdh_params(secret: &SecretKey) -> Result<Vec<u8>, Tls12Error> {
    let point = secret.public_key().to_sec1_point(false);
    let point = point.as_bytes();
    if point.len() != 65 || point[0] != 4 {
        return Err(Tls12Error::InvalidEcdhePoint);
    }
    let mut params = Vec::with_capacity(4 + point.len());
    params.extend_from_slice(&[0x03, 0x00, NAMED_CURVE as u8, point.len() as u8]);
    params.extend_from_slice(point);
    Ok(params)
}

/// RFC 5246 §7.4.3: sign client_random || server_random || ECDHE params,
/// hashed once with SHA-256. `PrehashSigner` makes the hash choice explicit;
/// the p256 `Signer` trait would hash the message itself with its own digest.
fn sign_server_key_exchange(
    client_random: &[u8],
    server_random: &[u8; 32],
    params: &[u8],
    signing_key: &SigningKey,
) -> Result<Vec<u8>, Tls12Error> {
    let mut preimage = Vec::with_capacity(32 + 32 + params.len());
    preimage.extend_from_slice(client_random);
    preimage.extend_from_slice(server_random);
    preimage.extend_from_slice(params);
    let digest = Sha256::digest(preimage);
    let signature: Signature = signing_key
        .sign_prehash(&digest)
        .map_err(|_| Tls12Error::InvalidSignature)?;
    Ok(signature.to_der().as_bytes().to_vec())
}

#[cfg(test)]
#[path = "flight/tests.rs"]
mod tests;
