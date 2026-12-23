use super::*;

#[tokio::test]
async fn ascii_empty_user_challenge_flow_passes() {
    let repo = test_repo_with_user("ascii-flow", "carol", "s3cret!").await;
    let (addr, _shutdown) = start_tacacs(repo).await;
    let mut stream = tokio::time::timeout(IO_TIMEOUT, TcpStream::connect(addr))
        .await
        .unwrap()
        .unwrap();
    let session_id = 0x3333_4444;
    let start = encode_tacacs_authentication_start(&TacacsAuthenticationStart {
        action: 1,
        privilege_level: 1,
        authentication_type: qid_network::tacacs::AUTHEN_TYPE_ASCII,
        authentication_service: qid_network::tacacs::AUTHEN_SVC_LOGIN,
        user: String::new(),
        port: String::new(),
        remote_address: String::new(),
        data: Vec::new(),
    })
    .unwrap();
    let (_reply_header, clear) =
        roundtrip(&mut stream, &authen_header(session_id, 1, 0), start).await;
    let reply = parse_tacacs_authentication_reply(&clear).unwrap();
    assert_eq!(reply.status, qid_network::tacacs::AUTHEN_STATUS_GETUSER);
    let cont_user = encode_tacacs_authentication_continue(&TacacsAuthenticationContinue {
        user_msg: "carol".to_string(),
        data: Vec::new(),
        flags: 0,
    })
    .unwrap();
    let (_reply_header, clear) =
        roundtrip(&mut stream, &authen_header(session_id, 3, 0), cont_user).await;
    let reply = parse_tacacs_authentication_reply(&clear).unwrap();
    assert_eq!(reply.status, qid_network::tacacs::AUTHEN_STATUS_GETPASS);
    assert_ne!(
        reply.flags & qid_network::tacacs::AUTHEN_FLAG_NOECHO,
        0,
        "GETPASS must request hidden password input (NOECHO)"
    );
    let cont_pass = encode_tacacs_authentication_continue(&TacacsAuthenticationContinue {
        user_msg: "s3cret!".to_string(),
        data: Vec::new(),
        flags: 0,
    })
    .unwrap();
    let (_reply_header, clear) =
        roundtrip(&mut stream, &authen_header(session_id, 5, 0), cont_pass).await;
    let reply = parse_tacacs_authentication_reply(&clear).unwrap();
    assert_eq!(reply.status, qid_network::tacacs::AUTHEN_STATUS_PASS);
}

#[tokio::test]
async fn ascii_start_with_user_getpass_uses_noecho() {
    let repo = test_repo_with_user("ascii-noecho", "carol", "s3cret!").await;
    let (addr, _shutdown) = start_tacacs(repo).await;
    let mut stream = tokio::time::timeout(IO_TIMEOUT, TcpStream::connect(addr))
        .await
        .unwrap()
        .unwrap();
    let start = encode_tacacs_authentication_start(&TacacsAuthenticationStart {
        action: 1,
        privilege_level: 1,
        authentication_type: qid_network::tacacs::AUTHEN_TYPE_ASCII,
        authentication_service: qid_network::tacacs::AUTHEN_SVC_LOGIN,
        user: "carol".to_string(),
        port: String::new(),
        remote_address: String::new(),
        data: Vec::new(),
    })
    .unwrap();
    let (_reply_header, clear) =
        roundtrip(&mut stream, &authen_header(0x4444_5555, 1, 0), start).await;
    let reply = parse_tacacs_authentication_reply(&clear).unwrap();
    assert_eq!(reply.status, qid_network::tacacs::AUTHEN_STATUS_GETPASS);
    assert_ne!(reply.flags & qid_network::tacacs::AUTHEN_FLAG_NOECHO, 0);
}
