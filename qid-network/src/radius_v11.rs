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
mod tests {
    use super::*;

    #[test]
    fn round_trips_opaque_token_and_attributes() -> QidResult<()> {
        let packet = RadiusV11Packet {
            code: RadiusCode::AccessRequest,
            token: [0xff, 0, 0x80, 0x12],
            attributes: vec![
                RadiusAttribute {
                    kind: 1,
                    value: b"alice",
                },
                RadiusAttribute {
                    kind: 1,
                    value: &[0, 0xff],
                },
            ],
        };
        let wire = encode_radius_v11_packet(&packet)?;
        assert_eq!(&wire[..8], &[1, 0, 0, 31, 0xff, 0, 0x80, 0x12]);
        assert_eq!(&wire[8..20], &[0; 12]);
        assert_eq!(&wire[20..], b"\x01\x07alice\x01\x04\x00\xff");

        let decoded = parse_radius_v11_packet(&wire)?;
        assert_eq!(decoded.code, packet.code);
        assert_eq!(decoded.token, packet.token);
        assert_eq!(encode_radius_v11_packet(&decoded)?, wire);
        Ok(())
    }

    #[test]
    fn ignores_reserved_fields_and_padding() -> QidResult<()> {
        let mut wire = [0xa5; RADIUS_HEADER_LEN + 1];
        wire[..8].copy_from_slice(&[2, 0xff, 0, 20, 4, 3, 2, 1]);

        let packet = parse_radius_v11_packet(&wire)?;
        assert_eq!(packet.code, RadiusCode::AccessAccept);
        assert_eq!(packet.token, [4, 3, 2, 1]);
        assert!(packet.attributes.is_empty());
        Ok(())
    }

    #[test]
    fn rejects_malformed_lengths_and_attributes() {
        fn wire(length: usize, body: &[u8]) -> Vec<u8> {
            let mut wire = vec![0; RADIUS_HEADER_LEN];
            wire[2..4].copy_from_slice(&(length as u16).to_be_bytes());
            wire.extend_from_slice(body);
            wire
        }

        for malformed in [
            vec![0; RADIUS_HEADER_LEN - 1],
            wire(19, &[]),
            wire(21, &[]),
            wire(21, &[1, 2]),     // TLV header would consume padding.
            wire(22, &[1, 1]),     // TLV length is smaller than its header.
            wire(22, &[1, 3, 42]), // TLV value would consume padding.
        ] {
            assert!(parse_radius_v11_packet(&malformed).is_err());
        }
    }

    #[test]
    fn enforces_packet_and_attribute_bounds() -> QidResult<()> {
        let value = [0; RADIUS_MAX_ATTRIBUTE_VALUE_LEN + 1];
        let mut packet = RadiusV11Packet {
            code: RadiusCode::AccessRequest,
            token: [0; 4],
            attributes: vec![RadiusAttribute {
                kind: 1,
                value: &value,
            }],
        };
        assert!(encode_radius_v11_packet(&packet).is_err());

        let max_attr = RadiusAttribute {
            kind: 1,
            value: &value[..RADIUS_MAX_ATTRIBUTE_VALUE_LEN],
        };
        // Fifteen 255-byte TLVs and one 251-byte TLV fill a 4096-byte packet.
        packet.attributes = vec![max_attr; 15];
        packet.attributes.push(RadiusAttribute {
            kind: 1,
            value: &value[..249],
        });
        let mut wire = encode_radius_v11_packet(&packet)?;
        assert_eq!(wire.len(), RADIUS_MAX_PACKET_LEN);
        assert_eq!(parse_radius_v11_packet(&wire)?.attributes.len(), 16);

        packet.attributes.push(RadiusAttribute {
            kind: 1,
            value: &[],
        });
        assert!(encode_radius_v11_packet(&packet).is_err());

        // The overlong packet has valid TLVs, so only the packet bound rejects it.
        wire.extend_from_slice(&[1, 2]);
        let length = wire.len() as u16;
        wire[2..4].copy_from_slice(&length.to_be_bytes());
        assert!(parse_radius_v11_packet(&wire).is_err());
        Ok(())
    }
}
