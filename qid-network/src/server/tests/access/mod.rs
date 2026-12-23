use super::*;

const TEST_CONTEXT: RadiusAccessRequestContext = RadiusAccessRequestContext::Udp(SocketAddr::new(
    std::net::IpAddr::V4(std::net::Ipv4Addr::new(192, 0, 2, 1)),
    18120,
));

pub(super) const TEST_SECRET: &[u8] = b"synthetic-radius-challenge-test";

const EAP_RESPONSE: &[u8] = &[2, 9, 0, 10, 1, b'a', b'l', b'i', b'c', b'e'];

pub(super) fn signed_access_request(eap: Option<&[u8]>) -> QidResult<Vec<u8>> {
    let mut attributes = vec![RadiusAttribute {
        kind: attrs::USER_NAME,
        value: b"alice",
    }];
    if let Some(eap) = eap {
        attributes.push(RadiusAttribute {
            kind: attrs::EAP_MESSAGE,
            value: eap,
        });
    }
    signed_access_request_with_attributes(attributes)
}

fn signed_access_request_with_attributes(
    mut attributes: Vec<RadiusAttribute<'_>>,
) -> QidResult<Vec<u8>> {
    let authenticator = [0x42; 16];
    attributes.push(RadiusAttribute {
        kind: attrs::MESSAGE_AUTHENTICATOR,
        value: &[0; 16],
    });
    let mut wire = encode_radius_packet(&RadiusPacket {
        code: RadiusCode::AccessRequest,
        identifier: 17,
        authenticator,
        attributes,
    });
    let offset = wire.len() - 16;
    let mac = radius_message_authenticator(TEST_SECRET, &wire, &authenticator, offset)?;
    wire[offset..].copy_from_slice(&mac);
    Ok(wire)
}

mod authenticators;
mod challenges;
mod eap;
mod session;
mod users;
