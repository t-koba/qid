use super::eap::*;
use super::*;

/// Encode and sign a RADIUS response.
///
/// Access-Accept/Reject/Challenge responses always contain exactly one
/// first-position Message-Authenticator, inserted if absent and normalized
/// there if supplied. Its HMAC-MD5 uses the original Request Authenticator in
/// the packet header and a zeroed attribute value, before the MD5 Response
/// Authenticator. Other permitted responses retain a caller-supplied
/// Message-Authenticator at its supplied position. Duplicates or wrong
/// lengths are rejected, and Message-Authenticator is forbidden on
/// Accounting-Response (RFC 2869 table).
pub fn encode_radius_response(
    identifier: u8,
    request_authenticator: &[u8; 16],
    code: RadiusCode,
    mut attributes: Vec<(u8, Vec<u8>)>,
    shared_secret: &[u8],
) -> QidResult<Vec<u8>> {
    let has_eap = if code == RadiusCode::AccessChallenge {
        prepare_access_challenge(&mut attributes)?
    } else {
        attributes
            .iter()
            .any(|(kind, _)| *kind == attrs::EAP_MESSAGE)
    };
    let mut message_authenticator_index: Option<usize> = None;
    for (index, (kind, value)) in attributes.iter().enumerate() {
        if *kind == attrs::MESSAGE_AUTHENTICATOR {
            if value.len() != 16 {
                return Err(QidError::BadRequest {
                    message: "invalid RADIUS Message-Authenticator length".to_string(),
                });
            }
            if message_authenticator_index.is_some() {
                return Err(QidError::BadRequest {
                    message: "duplicate RADIUS Message-Authenticator".to_string(),
                });
            }
            message_authenticator_index = Some(index);
        }
    }
    if code == RadiusCode::AccountingResponse && message_authenticator_index.is_some() {
        return Err(QidError::BadRequest {
            message: "Message-Authenticator is not permitted in Accounting-Response".to_string(),
        });
    }
    let is_access = matches!(
        code,
        RadiusCode::AccessAccept | RadiusCode::AccessReject | RadiusCode::AccessChallenge
    );
    let is_coa_response = matches!(
        code,
        RadiusCode::CoAACK
            | RadiusCode::CoANAK
            | RadiusCode::DisconnectACK
            | RadiusCode::DisconnectNAK
    );
    if message_authenticator_index.is_some() && !(is_access || is_coa_response) {
        return Err(QidError::BadRequest {
            message: "Message-Authenticator is not permitted here".to_string(),
        });
    }
    if has_eap && !is_access {
        return Err(QidError::BadRequest {
            message: "EAP-Message is only permitted in Access responses".to_string(),
        });
    }
    if is_access {
        let authenticator = message_authenticator_index
            .map(|index| attributes.remove(index))
            .unwrap_or_else(|| (attrs::MESSAGE_AUTHENTICATOR, vec![0; 16]));
        attributes.insert(0, authenticator);
        message_authenticator_index = Some(0);
    }
    if let Some(index) = message_authenticator_index {
        attributes[index].1 = vec![0; 16];
    }
    let length = RADIUS_HEADER_LEN
        + attributes
            .iter()
            .map(|(_, value)| value.len() + 2)
            .sum::<usize>();
    if length > RADIUS_MAX_PACKET_LEN
        || attributes
            .iter()
            .any(|(_, value)| value.len() > RADIUS_MAX_ATTRIBUTE_VALUE_LEN)
    {
        return Err(QidError::BadRequest {
            message: "RADIUS response packet or attribute is too long".to_string(),
        });
    }
    if code == RadiusCode::AccessChallenge && has_eap {
        validate_eap_challenge(&attributes)?;
    }
    let mut buf = encode_radius_packet(&RadiusPacket {
        code,
        identifier,
        authenticator: *request_authenticator,
        attributes: attributes
            .iter()
            .map(|(kind, value)| RadiusAttribute { kind: *kind, value })
            .collect(),
    });
    if let Some(index) = message_authenticator_index {
        let mut offset = RADIUS_HEADER_LEN;
        for (current, (_, value)) in attributes.iter().enumerate() {
            if current == index {
                offset += 2;
                break;
            }
            offset += value.len() + 2;
        }
        let mac = radius_message_authenticator(shared_secret, &buf, request_authenticator, offset)?;
        buf[offset..offset + 16].copy_from_slice(&mac);
    }
    let authenticator = radius_authenticator(shared_secret, &buf, request_authenticator);
    buf[4..RADIUS_HEADER_LEN].copy_from_slice(&authenticator);
    Ok(buf)
}

// Called only after checking for Accounting-Request, CoA-Request or Disconnect-Request.
pub(super) fn verify_signed_request(
    secret: &[u8],
    wire: &[u8],
    request: &RadiusPacket<'_>,
) -> QidResult<()> {
    let expected = radius_authenticator(secret, wire, &[0; 16]);
    if !constant_time_eq(expected, request.authenticator) {
        return Err(QidError::Unauthorized {
            message: "RADIUS request authenticator mismatch".to_string(),
        });
    }
    Ok(())
}

pub(super) fn verify_request_message_authenticator(
    secret: &[u8],
    wire: &[u8],
    request: &RadiusPacket<'_>,
    header_authenticator: &[u8; 16],
    required: bool,
) -> QidResult<()> {
    let mut offset = RADIUS_HEADER_LEN + 2;
    let mut message_authenticator = None;
    for attr in &request.attributes {
        if attr.kind == attrs::MESSAGE_AUTHENTICATOR {
            if attr.value.len() != 16 || message_authenticator.is_some() {
                return Err(QidError::BadRequest {
                    message: "invalid or duplicate RADIUS Message-Authenticator".to_string(),
                });
            }
            message_authenticator = Some((offset, attr.value));
        }
        offset += attr.value.len() + 2;
    }
    if let Some((offset, value)) = message_authenticator {
        let expected = radius_message_authenticator(secret, wire, header_authenticator, offset)?;
        if !constant_time_eq(expected, value) {
            return Err(QidError::Unauthorized {
                message: "RADIUS Message-Authenticator mismatch".to_string(),
            });
        }
    } else if required {
        return Err(QidError::Unauthorized {
            message: "RADIUS Access-Request requires Message-Authenticator".to_string(),
        });
    }
    Ok(())
}
