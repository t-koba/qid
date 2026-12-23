use super::*;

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
