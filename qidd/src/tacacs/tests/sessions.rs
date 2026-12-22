use super::accounting::{accounting_test_body, accounting_test_reply_status};
use super::*;

#[tokio::test]
async fn chap_start_fails() {
    let repo = test_repo_with_user("chap", "gina", "gina-pass").await;
    let (addr, _shutdown) = start_tacacs(repo).await;
    let mut stream = tokio::time::timeout(IO_TIMEOUT, TcpStream::connect(addr))
        .await
        .unwrap()
        .unwrap();
    let start = encode_tacacs_authentication_start(&TacacsAuthenticationStart {
        action: 1,
        privilege_level: 1,
        authentication_type: qid_network::tacacs::AUTHEN_TYPE_CHAP,
        authentication_service: qid_network::tacacs::AUTHEN_SVC_LOGIN,
        user: "gina".to_string(),
        port: String::new(),
        remote_address: String::new(),
        data: b"chap-bytes".to_vec(),
    })
    .unwrap();
    let (_reply_header, clear) =
        roundtrip(&mut stream, &authen_header(0xdddd_eeee, 1, 0), start).await;
    let reply = parse_tacacs_authentication_reply(&clear).unwrap();
    assert_eq!(reply.status, qid_network::tacacs::AUTHEN_STATUS_FAIL);
}

pub(super) fn author_request(user: &str, privilege_level: u8) -> Vec<u8> {
    encode_tacacs_authorization_request(&TacacsAuthorizationRequest {
        authentication_method: qid_network::tacacs::AUTHOR_METH_TACACSPLUS,
        privilege_level,
        authentication_type: qid_network::tacacs::AUTHEN_TYPE_PAP,
        authentication_service: qid_network::tacacs::AUTHEN_SVC_LOGIN,
        user: user.to_string(),
        port: String::new(),
        remote_address: String::new(),
        arguments: vec!["service=shell".to_string()],
    })
    .unwrap()
}

pub(super) fn ascii_start(user: &str) -> Vec<u8> {
    encode_tacacs_authentication_start(&TacacsAuthenticationStart {
        action: 1,
        privilege_level: 1,
        authentication_type: qid_network::tacacs::AUTHEN_TYPE_ASCII,
        authentication_service: qid_network::tacacs::AUTHEN_SVC_LOGIN,
        user: user.to_string(),
        port: String::new(),
        remote_address: String::new(),
        data: Vec::new(),
    })
    .unwrap()
}

pub(super) fn ascii_continue(user_msg: &str) -> Vec<u8> {
    encode_tacacs_authentication_continue(&TacacsAuthenticationContinue {
        user_msg: user_msg.to_string(),
        data: Vec::new(),
        flags: 0,
    })
    .unwrap()
}

#[tokio::test]
async fn first_reply_carries_single_connect_later_replies_do_not() {
    let repo = test_repo_with_user("single-connect", "alice", "alice-pass").await;
    let (addr, _shutdown) = start_tacacs(repo).await;
    let mut stream = tokio::time::timeout(IO_TIMEOUT, TcpStream::connect(addr))
        .await
        .unwrap()
        .unwrap();
    let session_id = 0x0bad_f00d;
    // The FIRST request carries the flag, negotiating reuse (RFC 8907
    // section 4.3); later request flags never change the negotiation.
    let (first_header, first_clear) = roundtrip(
        &mut stream,
        &authen_header_sc(session_id, 1, 0),
        pap_start("alice", "alice-pass"),
    )
    .await;
    let reply = parse_tacacs_authentication_reply(&first_clear).unwrap();
    assert_eq!(reply.status, qid_network::tacacs::AUTHEN_STATUS_PASS);
    assert_ne!(
        first_header.flags & qid_network::tacacs::FLAG_SINGLE_CONNECT,
        0,
        "first reply must advertise FLAG_SINGLE_CONNECT"
    );
    let (second_header, second_clear) = roundtrip(
        &mut stream,
        &author_header(session_id, 3, 0),
        author_request("alice", 1),
    )
    .await;
    let reply = parse_tacacs_authorization_reply(&second_clear).unwrap();
    assert_eq!(reply.status, qid_network::tacacs::AUTHOR_STATUS_PASS_ADD);
    assert_eq!(
        second_header.flags & qid_network::tacacs::FLAG_SINGLE_CONNECT,
        0,
        "only the first reply carries FLAG_SINGLE_CONNECT"
    );
}

#[tokio::test]
async fn without_negotiation_connection_closes_after_one_session() {
    let repo = test_repo_with_user("no-single", "alice", "alice-pass").await;
    let (addr, _shutdown) = start_tacacs(repo).await;
    let mut stream = tokio::time::timeout(IO_TIMEOUT, TcpStream::connect(addr))
        .await
        .unwrap()
        .unwrap();
    // First request carries no flag: no reuse is negotiated.
    let (_reply_header, clear) = roundtrip(
        &mut stream,
        &authen_header(0x6000_0001, 1, 0),
        pap_start("alice", "alice-pass"),
    )
    .await;
    let reply = parse_tacacs_authentication_reply(&clear).unwrap();
    assert_eq!(reply.status, qid_network::tacacs::AUTHEN_STATUS_PASS);
    // A second session gets no reply: the connection is closed.
    write_request(
        &mut stream,
        &authen_header(0x6000_0002, 1, 0),
        pap_start("alice", "alice-pass"),
    )
    .await;
    expect_closed(&mut stream, "second session without negotiation").await;
}

#[tokio::test]
async fn without_negotiation_accounting_closes_connection() {
    let repo = test_repo_with_user("no-single-acct", "erin", "erin-pass").await;
    let (addr, _shutdown) = start_tacacs(repo).await;
    let mut stream = tokio::time::timeout(IO_TIMEOUT, TcpStream::connect(addr))
        .await
        .unwrap()
        .unwrap();
    let body = accounting_test_body("erin", vec!["task-id=1".to_string()]);
    let header = TacacsHeader {
        version: 0xc1,
        tacacs_type: TacacsType::Accounting,
        sequence_number: 1,
        flags: 0,
        session_id: 0x6000_0011,
        length: 0,
    };
    let (_reply_header, clear) = roundtrip(&mut stream, &header, body).await;
    assert_eq!(
        accounting_test_reply_status(&clear),
        qid_network::tacacs::ACCT_STATUS_SUCCESS
    );
    write_request(
        &mut stream,
        &authen_header(0x6000_0012, 1, 0),
        pap_start("erin", "erin-pass"),
    )
    .await;
    expect_closed(&mut stream, "session after accounting without negotiation").await;
}

#[tokio::test]
async fn negotiated_connection_reuses_distinct_session_ids() {
    let repo = test_repo_with_user("negotiated", "alice", "alice-pass").await;
    let (addr, _shutdown) = start_tacacs(repo).await;
    let mut stream = tokio::time::timeout(IO_TIMEOUT, TcpStream::connect(addr))
        .await
        .unwrap()
        .unwrap();
    // First request negotiates reuse (RFC 8907 section 4.3).
    let (_reply_header, clear) = roundtrip(
        &mut stream,
        &authen_header_sc(0x6000_0021, 1, 0),
        pap_start("alice", "alice-pass"),
    )
    .await;
    let reply = parse_tacacs_authentication_reply(&clear).unwrap();
    assert_eq!(reply.status, qid_network::tacacs::AUTHEN_STATUS_PASS);
    // Second session with a DISTINCT session id succeeds on the same
    // connection.
    let (_reply_header, clear) = roundtrip(
        &mut stream,
        &author_header(0x6000_0022, 1, 0),
        author_request("alice", 1),
    )
    .await;
    let reply = parse_tacacs_authorization_reply(&clear).unwrap();
    assert_eq!(reply.status, qid_network::tacacs::AUTHOR_STATUS_PASS_ADD);
}

#[tokio::test]
async fn flag_only_on_later_packet_does_not_negotiate() {
    let repo = test_repo_with_user("late-flag", "alice", "alice-pass").await;
    let (addr, _shutdown) = start_tacacs(repo).await;
    let mut stream = tokio::time::timeout(IO_TIMEOUT, TcpStream::connect(addr))
        .await
        .unwrap()
        .unwrap();
    // First request carries no flag: negotiation fails even though the
    // second packet sets the flag (only the first exchange negotiates).
    let (_reply_header, clear) = roundtrip(
        &mut stream,
        &authen_header(0x6000_0031, 1, 0),
        pap_start("alice", "alice-pass"),
    )
    .await;
    let reply = parse_tacacs_authentication_reply(&clear).unwrap();
    assert_eq!(reply.status, qid_network::tacacs::AUTHEN_STATUS_PASS);
    write_request(
        &mut stream,
        &author_header(0x6000_0032, 1, qid_network::tacacs::FLAG_SINGLE_CONNECT),
        author_request("alice", 1),
    )
    .await;
    expect_closed(
        &mut stream,
        "late FLAG_SINGLE_CONNECT must not reopen reuse",
    )
    .await;
}

#[tokio::test]
async fn pap_then_authorization_with_new_session_id_passes() {
    let repo = test_repo_with_user("new-session", "alice", "alice-pass").await;
    let (addr, _shutdown) = start_tacacs(repo).await;
    let mut stream = tokio::time::timeout(IO_TIMEOUT, TcpStream::connect(addr))
        .await
        .unwrap()
        .unwrap();
    let auth_session = 0x1111_0001;
    // Negotiate single-connect on the first request so the second
    // session reuses this connection (RFC 8907 section 4.3).
    let (_reply_header, clear) = roundtrip(
        &mut stream,
        &authen_header_sc(auth_session, 1, 0),
        pap_start("alice", "alice-pass"),
    )
    .await;
    let reply = parse_tacacs_authentication_reply(&clear).unwrap();
    assert_eq!(reply.status, qid_network::tacacs::AUTHEN_STATUS_PASS);
    let author_session = 0x2222_0002;
    let (_reply_header, clear) = roundtrip(
        &mut stream,
        &TacacsHeader {
            version: 0xc1,
            tacacs_type: TacacsType::Authorization,
            sequence_number: 1,
            flags: 0,
            session_id: author_session,
            length: 0,
        },
        author_request("alice", 1),
    )
    .await;
    let reply = parse_tacacs_authorization_reply(&clear).unwrap();
    assert_eq!(reply.status, qid_network::tacacs::AUTHOR_STATUS_PASS_ADD);
}

#[tokio::test]
async fn interleaved_ascii_sessions_both_complete() {
    let repo = test_repo_with_user("interleaved", "alice", "alice-pass").await;
    add_user(&repo, "bob", "bob-pass").await;
    let (addr, _shutdown) = start_tacacs(repo).await;
    let mut stream = tokio::time::timeout(IO_TIMEOUT, TcpStream::connect(addr))
        .await
        .unwrap()
        .unwrap();
    let session_a = 0xa000_0001;
    let session_b = 0xb000_0002;
    // Start both ASCII logins before answering either challenge. The
    // first request negotiates single-connect so both sessions may
    // interleave on this connection (RFC 8907 section 4.3); flags on
    // later packets never change the negotiation.
    let (_reply_header, clear) = roundtrip(
        &mut stream,
        &authen_header_sc(session_a, 1, 0),
        ascii_start(""),
    )
    .await;
    let reply = parse_tacacs_authentication_reply(&clear).unwrap();
    assert_eq!(reply.status, qid_network::tacacs::AUTHEN_STATUS_GETUSER);
    let (_reply_header, clear) = roundtrip(
        &mut stream,
        &authen_header(session_b, 1, 0),
        ascii_start(""),
    )
    .await;
    let reply = parse_tacacs_authentication_reply(&clear).unwrap();
    assert_eq!(reply.status, qid_network::tacacs::AUTHEN_STATUS_GETUSER);
    // Alternate the continuations: each session keeps its own pending state.
    let (_reply_header, clear) = roundtrip(
        &mut stream,
        &authen_header(session_a, 3, 0),
        ascii_continue("alice"),
    )
    .await;
    let reply = parse_tacacs_authentication_reply(&clear).unwrap();
    assert_eq!(reply.status, qid_network::tacacs::AUTHEN_STATUS_GETPASS);
    let (_reply_header, clear) = roundtrip(
        &mut stream,
        &authen_header(session_b, 3, 0),
        ascii_continue("bob"),
    )
    .await;
    let reply = parse_tacacs_authentication_reply(&clear).unwrap();
    assert_eq!(reply.status, qid_network::tacacs::AUTHEN_STATUS_GETPASS);
    let (_reply_header, clear) = roundtrip(
        &mut stream,
        &authen_header(session_a, 5, 0),
        ascii_continue("alice-pass"),
    )
    .await;
    let reply = parse_tacacs_authentication_reply(&clear).unwrap();
    assert_eq!(reply.status, qid_network::tacacs::AUTHEN_STATUS_PASS);
    let (_reply_header, clear) = roundtrip(
        &mut stream,
        &authen_header(session_b, 5, 0),
        ascii_continue("bob-pass"),
    )
    .await;
    let reply = parse_tacacs_authentication_reply(&clear).unwrap();
    assert_eq!(reply.status, qid_network::tacacs::AUTHEN_STATUS_PASS);
}
