use super::*;

#[test]
fn tacacs_header_version_round_trip() {
    for version in [0xc0u8, 0xc1u8] {
        let header = TacacsHeader {
            version,
            tacacs_type: TacacsType::Authentication,
            sequence_number: 1,
            flags: 0,
            session_id: 7,
            length: 0,
        };
        let encoded = encode_tacacs_header(&header);
        assert_eq!(encoded[0], version);
        assert_eq!(parse_tacacs_header(&encoded).unwrap(), header);
    }
}

#[test]
fn tacacs_header_rejects_bad_versions() {
    for version in [0xb1u8, 0xc2u8, 0xd0u8, 0x00u8] {
        let bytes = vec![version, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        assert!(parse_tacacs_header(&bytes).is_err());
    }
    // Too short still fails even with a good version.
    assert!(parse_tacacs_header(&[0xc0, 1, 1]).is_err());
}

#[test]
fn tacacs_reply_header_echoes_request() {
    let request = TacacsHeader {
        version: 0xc1,
        tacacs_type: TacacsType::Authentication,
        sequence_number: 1,
        flags: tacacs::FLAG_SINGLE_CONNECT,
        session_id: 42,
        length: 10,
    };
    let reply = tacacs_reply_header(&request, 20);
    assert_eq!(reply.version, 0xc1);
    assert_eq!(reply.tacacs_type, TacacsType::Authentication);
    assert_eq!(reply.sequence_number, 2);
    assert_eq!(reply.flags, tacacs::FLAG_SINGLE_CONNECT);
    assert_eq!(reply.session_id, 42);
    assert_eq!(reply.length, 20);
    let wrapping = TacacsHeader {
        sequence_number: 0xff,
        ..request
    };
    assert_eq!(tacacs_reply_header(&wrapping, 0).sequence_number, 0x00);
    // The ASCII minor version echoes too.
    let ascii = TacacsHeader {
        version: 0xc0,
        ..request
    };
    assert_eq!(tacacs_reply_header(&ascii, 5).version, 0xc0);
}
