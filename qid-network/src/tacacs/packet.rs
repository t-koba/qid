use super::*;

/// Build the header for a reply to `request`: same version, type, flags and
/// session, sequence number incremented by one, `length` set to the reply
/// body length. Body obfuscation still uses the reply's own sequence number.
pub fn tacacs_reply_header(request: &TacacsHeader, body_len: u32) -> TacacsHeader {
    TacacsHeader {
        version: request.version,
        tacacs_type: request.tacacs_type,
        sequence_number: request.sequence_number.wrapping_add(1),
        flags: request.flags,
        session_id: request.session_id,
        length: body_len,
    }
}

/// TACACS+ body obfuscation (RFC 8907 §4.4): the body is XORed against a
/// pseudo-random pad derived from the shared secret, the session id, the
/// version and the sequence number. `pad_1 = MD5(session_id || key ||
/// version || seq_no)` and each further 16-octet block chains the previous
/// digest back in: `pad_n = MD5(session_id || key || version || seq_no ||
/// pad_{n-1})`.
pub fn tacacs_obfuscate_body(
    body: &[u8],
    key: &[u8],
    session_id: u32,
    version: u8,
    sequence_number: u8,
) -> QidResult<Vec<u8>> {
    if body.len() > 65535 {
        return Err(QidError::Crypto {
            message: format!("TACACS+ body length {} exceeds maximum 65535", body.len()),
        });
    }
    let mut prefix = Vec::with_capacity(6 + key.len());
    prefix.extend_from_slice(&session_id.to_be_bytes());
    prefix.extend_from_slice(key);
    prefix.push(version);
    prefix.push(sequence_number);
    let mut pad = Vec::with_capacity(body.len());
    let mut previous = Md5::digest(&prefix);
    pad.extend_from_slice(&previous);
    while pad.len() < body.len() {
        let mut next_input = Vec::with_capacity(prefix.len() + previous.len());
        next_input.extend_from_slice(&prefix);
        next_input.extend_from_slice(&previous);
        previous = Md5::digest(&next_input);
        pad.extend_from_slice(&previous);
    }
    pad.truncate(body.len());
    Ok(body.iter().zip(pad.iter()).map(|(a, b)| a ^ b).collect())
}

/// Reverse of [`tacacs_obfuscate_body`].
pub fn tacacs_deobfuscate_body(
    body: &[u8],
    key: &[u8],
    session_id: u32,
    version: u8,
    sequence_number: u8,
) -> QidResult<Vec<u8>> {
    tacacs_obfuscate_body(body, key, session_id, version, sequence_number)
}

/// Compute the TACACS+ per-packet checksum per RFC 8907 §4.3.
///
/// The checksum is the MD5 hash of:
///   session_id (4 octets) || version (1 octet) || seq_no (1 octet)
///   || shared_secret || padded_body
/// where padded_body is the body padded with NUL bytes to a multiple of 16.
pub fn tacacs_packet_checksum(
    body: &[u8],
    key: &[u8],
    session_id: u32,
    version: u8,
    sequence_number: u8,
) -> [u8; 16] {
    let pad_len = (16 - (body.len() % 16)) % 16;
    let mut input = Vec::with_capacity(6 + key.len() + body.len() + pad_len);
    input.extend_from_slice(&session_id.to_be_bytes());
    input.push(version);
    input.push(sequence_number);
    input.extend_from_slice(key);
    input.extend_from_slice(body);
    input.resize(input.len() + pad_len, 0);
    let digest = Md5::digest(&input);
    let mut out = [0u8; 16];
    out.copy_from_slice(&digest);
    out
}
