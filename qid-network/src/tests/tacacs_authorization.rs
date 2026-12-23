use super::*;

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
