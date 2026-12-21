//! RADIUS/1.1 packet format (RFC 9765).

use qid_core::error::{QidError, QidResult};

use crate::{
    RADIUS_HEADER_LEN, RADIUS_MAX_ATTRIBUTE_VALUE_LEN, RADIUS_MAX_PACKET_LEN, RadiusAttribute,
    RadiusCode, attrs, encode_radius_attributes, parse_radius_wire,
};

#[derive(Debug, Clone)]
pub struct RadiusV11Packet<'a> {
    pub code: RadiusCode,
    pub token: [u8; 4],
    pub attributes: Vec<RadiusAttribute<'a>>,
}

/// Parse a RADIUS/1.1 packet, ignoring both reserved fields and padding beyond Length.
pub fn parse_radius_v11_packet(bytes: &[u8]) -> QidResult<RadiusV11Packet<'_>> {
    let (wire, attributes) = parse_radius_wire(bytes)?;
    let mut token = [0; 4];
    token.copy_from_slice(&wire[4..8]);
    Ok(RadiusV11Packet {
        code: RadiusCode::from_byte(wire[0]),
        token,
        attributes,
    })
}

impl RadiusV11Packet<'_> {
    /// RFC 9765 §5: a received Message-Authenticator has no semantics on this transport.
    pub(crate) fn ignore_message_authenticator(&mut self) {
        self.attributes
            .retain(|attr| attr.kind != attrs::MESSAGE_AUTHENTICATOR);
    }
}

/// Encode a RADIUS/1.1 packet with both reserved fields zeroed.
pub fn encode_radius_v11_packet(packet: &RadiusV11Packet<'_>) -> QidResult<Vec<u8>> {
    let mut length = RADIUS_HEADER_LEN;
    for attr in &packet.attributes {
        if attr.value.len() > RADIUS_MAX_ATTRIBUTE_VALUE_LEN {
            return Err(QidError::BadRequest {
                message: format!(
                    "RADIUS attribute value exceeds {RADIUS_MAX_ATTRIBUTE_VALUE_LEN} bytes"
                ),
            });
        }
        length += attr.value.len() + 2;
        if length > RADIUS_MAX_PACKET_LEN {
            return Err(QidError::BadRequest {
                message: format!("invalid RADIUS packet length {length}"),
            });
        }
    }

    let mut wire = Vec::with_capacity(length);
    wire.extend_from_slice(&[packet.code.as_byte(), 0]);
    wire.extend_from_slice(&(length as u16).to_be_bytes());
    wire.extend_from_slice(&packet.token);
    wire.resize(RADIUS_HEADER_LEN, 0);
    encode_radius_attributes(&mut wire, &packet.attributes);
    Ok(wire)
}

#[cfg(test)]
#[path = "radius_v11/tests.rs"]
mod tests;
