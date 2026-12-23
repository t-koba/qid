use super::*;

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
