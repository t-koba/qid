use super::*;

#[test]
fn radius_round_trip() {
    let attributes = vec![RadiusAttribute {
        kind: attrs::USER_NAME,
        value: b"alice",
    }];
    let packet = RadiusPacket {
        code: RadiusCode::AccessRequest,
        identifier: 1,
        authenticator: [0u8; 16],
        attributes,
    };
    let encoded = encode_radius_packet(&packet);
    let parsed = parse_radius_packet(&encoded).unwrap();
    assert_eq!(parsed.code, RadiusCode::AccessRequest);
    assert_eq!(parsed.attributes[0].value, b"alice");
}

#[test]
fn radius_attrs_name_lookup() {
    assert_eq!(radius_attrs::attr_name(1), "User-Name");
    assert_eq!(radius_attrs::attr_name(126), "Operator-Name");
    assert_eq!(radius_attrs::attr_name(255), "Unknown");
}
