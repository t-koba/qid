use super::*;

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
