use super::access::TEST_SECRET;
use super::*;

pub(super) fn signed_accounting_request(
    identifier: u8,
    attributes: Vec<RadiusAttribute<'_>>,
) -> QidResult<Vec<u8>> {
    let mut wire = encode_radius_packet(&RadiusPacket {
        code: RadiusCode::AccountingRequest,
        identifier,
        authenticator: [0; 16],
        attributes,
    });
    let authenticator = radius_authenticator(TEST_SECRET, &wire, &[0; 16]);
    wire[4..20].copy_from_slice(&authenticator);
    Ok(wire)
}

pub(super) fn signed_coa_request(
    code: RadiusCode,
    mut attributes: Vec<RadiusAttribute<'_>>,
    include_message_authenticator: bool,
) -> QidResult<Vec<u8>> {
    if include_message_authenticator {
        attributes.push(RadiusAttribute {
            kind: attrs::MESSAGE_AUTHENTICATOR,
            value: &[0; 16],
        });
    }
    let mut wire = encode_radius_packet(&RadiusPacket {
        code,
        identifier: 7,
        authenticator: [0; 16],
        attributes,
    });
    if include_message_authenticator {
        let offset = wire.len() - 16;
        let message_authenticator =
            radius_message_authenticator(TEST_SECRET, &wire, &[0; 16], offset)?;
        wire[offset..].copy_from_slice(&message_authenticator);
    }
    let request_authenticator = radius_authenticator(TEST_SECRET, &wire, &[0; 16]);
    wire[4..20].copy_from_slice(&request_authenticator);
    Ok(wire)
}

mod record;
mod response;
mod sink;
mod stdout;
