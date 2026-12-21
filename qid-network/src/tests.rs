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
fn eap_parses_identity() {
    // Code=1 (Request), Identifier=5, Length=6, Type=1 (Identity), Data="a"
    let frame = parse_eap_frame(&[1, 5, 0, 6, 1, b'a']).unwrap();
    assert_eq!(frame.code, EapCode::Request);
    assert_eq!(frame.method, Some(EapMethod::Identity));
}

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
fn tacacs_authentication_start_exact_bytes() {
    // Fixed part is action/priv/type/service plus four lengths (RFC 8907 §5.1);
    // this pins the layout instead of only round-tripping it.
    let start = TacacsAuthenticationStart {
        action: tacacs::AUTHEN_ACTION_LOGIN,
        privilege_level: 1,
        authentication_type: tacacs::AUTHEN_TYPE_ASCII,
        authentication_service: tacacs::AUTHEN_SVC_LOGIN,
        user: "alice".to_string(),
        port: "tty0".to_string(),
        remote_address: "host".to_string(),
        data: b"extra".to_vec(),
    };
    let body = encode_tacacs_authentication_start(&start).unwrap();
    let expected: Vec<u8> = vec![
        0x01, 0x01, 0x01, 0x01, 0x05, 0x04, 0x04, 0x05, b'a', b'l', b'i', b'c', b'e', b't', b't',
        b'y', b'0', b'h', b'o', b's', b't', b'e', b'x', b't', b'r', b'a',
    ];
    assert_eq!(body, expected);
    assert_eq!(parse_tacacs_authentication_start(&body).unwrap(), start);
}

#[test]
fn tacacs_authentication_start_round_trip() {
    let start = TacacsAuthenticationStart {
        action: tacacs::AUTHEN_ACTION_CHPASS,
        privilege_level: tacacs::PRIV_LVL_ROOT,
        authentication_type: tacacs::AUTHEN_TYPE_CHAP,
        authentication_service: tacacs::AUTHEN_SVC_PPP,
        user: String::new(),
        port: "console".to_string(),
        remote_address: "198.51.100.7".to_string(),
        data: b"challenge".to_vec(),
    };
    let body = encode_tacacs_authentication_start(&start).unwrap();
    assert_eq!(parse_tacacs_authentication_start(&body).unwrap(), start);
}

#[test]
fn tacacs_authentication_continue_round_trip() {
    let msg = TacacsAuthenticationContinue {
        user_msg: "Password: ".to_string(),
        data: vec![0xff, 0x00, b'p', b'w'],
        flags: 0,
    };
    let body = encode_tacacs_authentication_continue(&msg).unwrap();
    // Lengths come first, flags after them (RFC 8907 §5.3).
    assert_eq!(body[0..2], [0x00, 0x0a]);
    assert_eq!(body[2..4], [0x00, 0x04]);
    assert_eq!(body[4], 0);
    assert_eq!(parse_tacacs_authentication_continue(&body).unwrap(), msg);
    // Flags byte round-trips in position 4.
    let aborted = TacacsAuthenticationContinue {
        flags: tacacs::CONTINUE_FLAG_ABORT,
        ..msg.clone()
    };
    let aborted_body = encode_tacacs_authentication_continue(&aborted).unwrap();
    assert_eq!(aborted_body[4], tacacs::CONTINUE_FLAG_ABORT);
    assert_eq!(
        parse_tacacs_authentication_continue(&aborted_body).unwrap(),
        aborted
    );
}

#[test]
fn tacacs_authentication_reply_round_trip() {
    let reply = TacacsAuthenticationReply {
        status: tacacs::AUTHEN_STATUS_GETPASS,
        flags: tacacs::AUTHEN_FLAG_NOECHO,
        msg: "enter password".to_string(),
        data: vec![1, 2, 3],
    };
    let body = encode_tacacs_authentication_reply(&reply).unwrap();
    assert_eq!(parse_tacacs_authentication_reply(&body).unwrap(), reply);
}

#[test]
fn tacacs_authorization_round_trip() {
    let request = TacacsAuthorizationRequest {
        authentication_method: tacacs::AUTHOR_METH_TACACSPLUS,
        privilege_level: tacacs::PRIV_LVL_USER,
        authentication_type: tacacs::AUTHEN_TYPE_ASCII,
        authentication_service: tacacs::AUTHEN_SVC_LOGIN,
        user: "shell".to_string(),
        port: "tty0".to_string(),
        remote_address: "203.0.113.9".to_string(),
        arguments: vec![
            "service=shell".to_string(),
            "cmd=show running-config".to_string(),
        ],
    };
    let body = encode_tacacs_authorization_request(&request).unwrap();
    // Fixed part is 4 method bytes + 3 string lengths + arg_cnt + 2 arg lengths.
    assert_eq!(body[0..8], [0x06, 0x01, 0x01, 0x01, 0x05, 0x04, 0x0b, 0x02]);
    assert_eq!(body[8..10], [13, 23]);
    assert_eq!(parse_tacacs_authorization_request(&body).unwrap(), request);
    let empty = TacacsAuthorizationRequest {
        arguments: Vec::new(),
        ..request.clone()
    };
    let empty_body = encode_tacacs_authorization_request(&empty).unwrap();
    assert_eq!(empty_body[7], 0);
    assert_eq!(
        parse_tacacs_authorization_request(&empty_body).unwrap(),
        empty
    );
}

#[test]
fn tacacs_authorization_reply_round_trip() {
    let reply = TacacsAuthorizationReply {
        status: tacacs::AUTHOR_STATUS_PASS_ADD,
        server_msg: "welcome".to_string(),
        data: vec![1, 2],
        arguments: vec!["service=shell".to_string(), "priv-lvl=15".to_string()],
    };
    let body = encode_tacacs_authorization_reply(&reply).unwrap();
    // status, arg_cnt, server_msg_len=7, data_len=2, arg lengths, then payloads.
    assert_eq!(
        &body[0..6],
        &[tacacs::AUTHOR_STATUS_PASS_ADD, 0x02, 0, 7, 0, 2]
    );
    assert_eq!(&body[6..8], &[13, 11]);
    assert_eq!(parse_tacacs_authorization_reply(&body).unwrap(), reply);
    // Empty server_msg/data still round-trips.
    let empty = TacacsAuthorizationReply {
        status: tacacs::AUTHOR_STATUS_PASS_REPL,
        server_msg: String::new(),
        data: Vec::new(),
        arguments: vec!["a=bcd".to_string()],
    };
    let empty_body = encode_tacacs_authorization_reply(&empty).unwrap();
    assert_eq!(
        &empty_body[0..6],
        &[tacacs::AUTHOR_STATUS_PASS_REPL, 0x01, 0, 0, 0, 0]
    );
    assert_eq!(
        parse_tacacs_authorization_reply(&empty_body).unwrap(),
        empty
    );
}

#[test]
fn tacacs_authorization_reply_rejects_trailing_bytes() {
    let reply = TacacsAuthorizationReply {
        status: tacacs::AUTHOR_STATUS_PASS_REPL,
        server_msg: "ok".to_string(),
        data: vec![0xAA, 0xBB, 0xCC],
        arguments: vec!["a=bcd".to_string()],
    };
    let mut body = encode_tacacs_authorization_reply(&reply).unwrap();
    assert_eq!(parse_tacacs_authorization_reply(&body).unwrap(), reply);
    body.push(0x00);
    assert!(parse_tacacs_authorization_reply(&body).is_err());
}

#[test]
fn tacacs_accounting_round_trip() {
    let request = TacacsAccountingRequest {
        flags: tacacs::ACCT_FLAG_START,
        authentication_method: tacacs::AUTHOR_METH_TACACSPLUS,
        privilege_level: tacacs::PRIV_LVL_USER,
        authentication_type: tacacs::AUTHEN_TYPE_ASCII,
        authentication_service: tacacs::AUTHEN_SVC_LOGIN,
        user: "shell".to_string(),
        port: "tty0".to_string(),
        remote_address: "203.0.113.9".to_string(),
        arguments: vec!["task=login".to_string(), "priv-lvl=1".to_string()],
    };
    let body = encode_tacacs_accounting_request(&request).unwrap();
    assert_eq!(
        body[0..9],
        [
            tacacs::ACCT_FLAG_START,
            tacacs::AUTHOR_METH_TACACSPLUS,
            0x01,
            0x01,
            0x01,
            0x05,
            0x04,
            0x0b,
            0x02
        ]
    );
    assert_eq!(body[9..11], [10, 10]);
    assert_eq!(parse_tacacs_accounting_request(&body).unwrap(), request);
}

#[test]
fn tacacs_accounting_reply_exact_bytes() {
    // Layout pins the status byte right after the two lengths (RFC 8907 §7.2).
    let reply = TacacsAccountingReply {
        status: tacacs::ACCT_STATUS_SUCCESS,
        server_msg: "ok".to_string(),
        data: vec![0xAA, 0xBB],
    };
    let body = encode_tacacs_accounting_reply(&reply).unwrap();
    assert_eq!(
        body,
        vec![0x00, 0x02, 0x00, 0x02, 0x01, b'o', b'k', 0xAA, 0xBB]
    );
    assert_eq!(parse_tacacs_accounting_reply(&body).unwrap(), reply);
    // Empty data still carries the status octet.
    let nodata = TacacsAccountingReply {
        status: tacacs::ACCT_STATUS_ERROR,
        server_msg: String::new(),
        data: Vec::new(),
    };
    let nodata_body = encode_tacacs_accounting_reply(&nodata).unwrap();
    assert_eq!(nodata_body, vec![0x00, 0x00, 0x00, 0x00, 0x02]);
    assert_eq!(parse_tacacs_accounting_reply(&nodata_body).unwrap(), nodata);
}

#[test]
fn tacacs_split_argument_cases() {
    assert_eq!(
        split_tacacs_argument("a=b"),
        Some(("a".to_string(), "b".to_string(), true))
    );
    assert_eq!(
        split_tacacs_argument("a*b"),
        Some(("a".to_string(), "b".to_string(), false))
    );
    assert_eq!(
        split_tacacs_argument("a="),
        Some(("a".to_string(), String::new(), true))
    );
    assert_eq!(
        split_tacacs_argument("a*b=c"),
        Some(("a".to_string(), "b=c".to_string(), false))
    );
    assert_eq!(
        split_tacacs_argument("a=b*c"),
        Some(("a".to_string(), "b*c".to_string(), true))
    );
    assert_eq!(split_tacacs_argument("noseparator"), None);
    assert_eq!(split_tacacs_argument("=x"), None);
    assert_eq!(split_tacacs_argument(""), None);
}

#[test]
fn tacacs_strings_decode_lossy_but_data_stays_bytes() {
    // Non-UTF8 port bytes still decode with replacement, without an error.
    let body = vec![0x01, 0x01, 0x01, 0x01, 0x00, 0x02, 0x00, 0x00, 0xff, b'a'];
    let parsed = parse_tacacs_authentication_start(&body).unwrap();
    assert_eq!(parsed.port, "\u{fffd}a");
    // Password-bearing continue data keeps its raw bytes.
    let mut cont = vec![0x00, 0x00, 0x00, 0x02, 0x00, 0xff, 0xfe];
    let parsed_cont = parse_tacacs_authentication_continue(&cont).unwrap();
    assert_eq!(parsed_cont.data, vec![0xff, 0xfe]);
    let mut trailing = body.clone();
    trailing.push(0x00);
    assert!(parse_tacacs_authentication_start(&trailing).is_err());
    cont.push(0x00);
    assert!(parse_tacacs_authentication_continue(&cont).is_err());
}

#[test]
fn tacacs_authentication_start_data_round_trips_binary() {
    // CHAP/MSCHAP START data is binary and must survive byte-identical.
    let start = TacacsAuthenticationStart {
        action: tacacs::AUTHEN_ACTION_LOGIN,
        privilege_level: 1,
        authentication_type: tacacs::AUTHEN_TYPE_CHAP,
        authentication_service: tacacs::AUTHEN_SVC_PPP,
        user: "alice".to_string(),
        port: "tty0".to_string(),
        remote_address: "host".to_string(),
        data: vec![0x01, 0xff, 0x00, 0xfe, b'c'],
    };
    let body = encode_tacacs_authentication_start(&start).unwrap();
    assert_eq!(parse_tacacs_authentication_start(&body).unwrap(), start);
    assert_eq!(
        parse_tacacs_authentication_start(&body).unwrap().data,
        vec![0x01, 0xff, 0x00, 0xfe, b'c']
    );
}

#[test]
fn tacacs_start_rejects_non_utf8_user() {
    // Hand-built START body with non-UTF-8 user bytes.
    let body = vec![0x01, 0x01, 0x01, 0x01, 0x02, 0x00, 0x00, 0x00, 0xff, b'a'];
    let error = parse_tacacs_authentication_start(&body).unwrap_err();
    assert!(
        matches!(&error, QidError::BadRequest { message }
                if message == "TACACS+ authentication start user is not valid UTF-8"),
        "unexpected error: {error:?}"
    );
}

#[test]
fn tacacs_authorization_request_rejects_non_utf8_user() {
    let request = TacacsAuthorizationRequest {
        authentication_method: tacacs::AUTHOR_METH_TACACSPLUS,
        privilege_level: tacacs::PRIV_LVL_USER,
        authentication_type: tacacs::AUTHEN_TYPE_ASCII,
        authentication_service: tacacs::AUTHEN_SVC_LOGIN,
        user: "shell".to_string(),
        port: "tty0".to_string(),
        remote_address: "203.0.113.9".to_string(),
        arguments: Vec::new(),
    };
    let mut body = encode_tacacs_authorization_request(&request).unwrap();
    // Corrupt the first user byte to non-UTF-8.
    body[8] = 0xff;
    let error = parse_tacacs_authorization_request(&body).unwrap_err();
    assert!(
        matches!(&error, QidError::BadRequest { message }
                if message == "TACACS+ authorization request user is not valid UTF-8"),
        "unexpected error: {error:?}"
    );
}

#[test]
fn tacacs_rejects_truncated_and_malformed_bodies() {
    assert!(parse_tacacs_authentication_start(&[]).is_err());
    assert!(parse_tacacs_authentication_start(&[1, 2, 3]).is_err());
    // Declared user length exceeds the body.
    assert!(parse_tacacs_authentication_start(&[1, 1, 1, 1, 5, 0, 0, 0, b'a', b'b']).is_err());
    // Trailing bytes after the declared strings.
    let mut start = encode_tacacs_authentication_start(&TacacsAuthenticationStart {
        action: 1,
        privilege_level: 1,
        authentication_type: 1,
        authentication_service: 1,
        user: "s".to_string(),
        port: String::new(),
        remote_address: String::new(),
        data: Vec::new(),
    })
    .unwrap();
    start.push(0x00);
    assert!(parse_tacacs_authentication_start(&start).is_err());

    assert!(parse_tacacs_authentication_continue(&[]).is_err());
    assert!(parse_tacacs_authentication_continue(&[0, 1, 0, 0]).is_err());
    assert!(parse_tacacs_authentication_continue(&[0, 5, 0, 0, 0, b'a']).is_err());

    assert!(parse_tacacs_authentication_reply(&[]).is_err());
    assert!(parse_tacacs_authentication_reply(&[1, 0, 0, 2, 0, 0, b'a']).is_err());

    assert!(parse_tacacs_authorization_request(&[]).is_err());
    // arg_cnt says 2 but only one length octet follows.
    assert!(parse_tacacs_authorization_request(&[6, 1, 1, 1, 0, 0, 0, 2, 3]).is_err());
    // Declared argument bytes are missing.
    assert!(parse_tacacs_authorization_request(&[6, 1, 1, 1, 0, 0, 0, 1, 9, b'a']).is_err());

    assert!(parse_tacacs_authorization_reply(&[]).is_err());
    assert!(parse_tacacs_authorization_reply(&[1, 1, 0, 0, 0, 0, 3]).is_err());

    assert!(parse_tacacs_accounting_request(&[]).is_err());
    assert!(parse_tacacs_accounting_request(&[2, 6, 1, 1, 1, 9, 0, 0, 0]).is_err());

    assert!(parse_tacacs_accounting_reply(&[]).is_err());
    assert!(parse_tacacs_accounting_reply(&[0, 0, 0, 0]).is_err());

    // Encoders reject strings that do not fit their length fields.
    let too_long = "x".repeat(256);
    assert!(
        encode_tacacs_authentication_start(&TacacsAuthenticationStart {
            action: 1,
            privilege_level: 1,
            authentication_type: 1,
            authentication_service: 1,
            user: too_long.clone(),
            port: String::new(),
            remote_address: String::new(),
            data: Vec::new(),
        })
        .is_err()
    );
    assert!(
        encode_tacacs_authorization_request(&TacacsAuthorizationRequest {
            authentication_method: 6,
            privilege_level: 1,
            authentication_type: 1,
            authentication_service: 1,
            user: String::new(),
            port: String::new(),
            remote_address: String::new(),
            arguments: vec![too_long.clone()],
        })
        .is_err()
    );
    assert!(
        encode_tacacs_accounting_request(&TacacsAccountingRequest {
            flags: 2,
            authentication_method: 6,
            privilege_level: 1,
            authentication_type: 1,
            authentication_service: 1,
            user: String::new(),
            port: String::new(),
            remote_address: String::new(),
            arguments: vec![too_long],
        })
        .is_err()
    );
}

#[test]
fn tacacs_obfuscation_round_trip() {
    let body: Vec<u8> = (0u8..48).collect();
    let key = b"secret";
    let obfuscated = tacacs_obfuscate_body(&body, key, 1, 0xc1, 1).unwrap();
    assert_ne!(obfuscated, body);
    let deobfuscated = tacacs_deobfuscate_body(&obfuscated, key, 1, 0xc1, 1).unwrap();
    assert_eq!(deobfuscated, body);
}

#[test]
fn tacacs_obfuscation_known_answer() {
    // 40-byte body spans three 16-byte pad blocks, so this exercises
    // the §4.4 chaining. Pads are hand-computed with one-shot MD5
    // digests, independent of the chaining loop under test.
    let key = b"shared-secret";
    let session_id = 0x01020304u32;
    let version = 0xc1u8;
    let sequence_number = 0x03u8;
    let body: Vec<u8> = (0u8..40).collect();
    let mut prefix = Vec::new();
    prefix.extend_from_slice(&session_id.to_be_bytes());
    prefix.extend_from_slice(key);
    prefix.push(version);
    prefix.push(sequence_number);
    let pad1 = Md5::digest(&prefix);
    let mut second = prefix.clone();
    second.extend_from_slice(&pad1);
    let pad2 = Md5::digest(&second);
    let mut third = prefix.clone();
    third.extend_from_slice(&pad2);
    let pad3 = Md5::digest(&third);
    let mut pad = Vec::new();
    pad.extend_from_slice(&pad1);
    pad.extend_from_slice(&pad2);
    pad.extend_from_slice(&pad3);
    pad.truncate(body.len());
    let expected: Vec<u8> = body.iter().zip(pad.iter()).map(|(a, b)| a ^ b).collect();
    assert_eq!(
        tacacs_obfuscate_body(&body, key, session_id, version, sequence_number).unwrap(),
        expected
    );
    // The old chaining (MD5 over the previous pad alone) must differ,
    // proving this test catches that ordering bug.
    let buggy_pad2 = Md5::digest(pad1);
    assert_ne!(pad2.as_slice(), buggy_pad2.as_slice());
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

#[test]
fn nai_parses_user_realm() {
    let nai = parse_nai("alice@example.com");
    assert_eq!(nai.user, "alice");
    assert_eq!(nai.realm, Some("example.com"));
}

#[test]
fn nai_parses_user_only() {
    let nai = parse_nai("bob");
    assert_eq!(nai.user, "bob");
    assert_eq!(nai.realm, None);
}

#[test]
fn nai_parses_user_empty_realm() {
    let nai = parse_nai("alice@");
    assert_eq!(nai.user, "alice");
    assert_eq!(nai.realm, None);
}

#[test]
fn radius_attrs_name_lookup() {
    assert_eq!(radius_attrs::attr_name(1), "User-Name");
    assert_eq!(radius_attrs::attr_name(126), "Operator-Name");
    assert_eq!(radius_attrs::attr_name(255), "Unknown");
}
