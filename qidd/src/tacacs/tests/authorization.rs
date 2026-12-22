use super::sessions::{ascii_continue, ascii_start, author_request};
use super::*;

#[tokio::test]
async fn stray_continue_without_pending_fails_only_that_session() {
    let repo = test_repo_with_user("stray-continue", "alice", "alice-pass").await;
    let (addr, _shutdown) = start_tacacs(repo).await;
    let mut stream = tokio::time::timeout(IO_TIMEOUT, TcpStream::connect(addr))
        .await
        .unwrap()
        .unwrap();
    // A CONTINUE with an unknown session_id fails that session but leaves
    // the connection usable: a later PAP login on another session passes.
    // The first request negotiates single-connect (RFC 8907 section 4.3).
    let session_id = 0xc0ff_ee01;
    let (_reply_header, clear) = roundtrip(
        &mut stream,
        &authen_header_sc(session_id, 3, 0),
        ascii_continue("alice"),
    )
    .await;
    let reply = parse_tacacs_authentication_reply(&clear).unwrap();
    assert_eq!(reply.status, qid_network::tacacs::AUTHEN_STATUS_FAIL);
    let (_reply_header, clear) = roundtrip(
        &mut stream,
        &authen_header(0xc0ff_ee02, 1, 0),
        pap_start("alice", "alice-pass"),
    )
    .await;
    let reply = parse_tacacs_authentication_reply(&clear).unwrap();
    assert_eq!(reply.status, qid_network::tacacs::AUTHEN_STATUS_PASS);
}

#[tokio::test]
async fn fresh_authorization_only_for_existing_user_passes() {
    let repo = test_repo_with_user("fresh-author", "alice", "alice-pass").await;
    let (addr, _shutdown) = start_tacacs(repo).await;
    let mut stream = tokio::time::timeout(IO_TIMEOUT, TcpStream::connect(addr))
        .await
        .unwrap()
        .unwrap();
    // The first request negotiates single-connect so both sessions
    // reuse this connection (RFC 8907 section 4.3).
    let header_for = |session_id: u32, flags: u8| TacacsHeader {
        version: 0xc1,
        tacacs_type: TacacsType::Authorization,
        sequence_number: 1,
        flags,
        session_id,
        length: 0,
    };
    let (_reply_header, clear) = roundtrip(
        &mut stream,
        &header_for(0xd000_0001, qid_network::tacacs::FLAG_SINGLE_CONNECT),
        author_request("alice", 1),
    )
    .await;
    let reply = parse_tacacs_authorization_reply(&clear).unwrap();
    assert_eq!(reply.status, qid_network::tacacs::AUTHOR_STATUS_PASS_ADD);
    let (_reply_header, clear) = roundtrip(
        &mut stream,
        &header_for(0xd000_0002, 0),
        author_request("nobody-there", 1),
    )
    .await;
    let reply = parse_tacacs_authorization_reply(&clear).unwrap();
    assert_eq!(reply.status, qid_network::tacacs::AUTHOR_STATUS_FAIL);
}

#[tokio::test]
async fn authorization_asserting_different_existing_user_passes() {
    let repo = test_repo_with_user("different-user", "alice", "alice-pass").await;
    add_user(&repo, "bob", "bob-pass").await;
    let (addr, _shutdown) = start_tacacs(repo).await;
    let mut stream = tokio::time::timeout(IO_TIMEOUT, TcpStream::connect(addr))
        .await
        .unwrap()
        .unwrap();
    let session_id = 0xe000_0001;
    // Negotiate single-connect so the authorization reuses this
    // connection (RFC 8907 section 4.3).
    let (_reply_header, clear) = roundtrip(
        &mut stream,
        &authen_header_sc(session_id, 1, 0),
        pap_start("alice", "alice-pass"),
    )
    .await;
    let reply = parse_tacacs_authentication_reply(&clear).unwrap();
    assert_eq!(reply.status, qid_network::tacacs::AUTHEN_STATUS_PASS);
    let (_reply_header, clear) = roundtrip(
        &mut stream,
        &TacacsHeader {
            version: 0xc1,
            tacacs_type: TacacsType::Authorization,
            sequence_number: 3,
            flags: 0,
            session_id,
            length: 0,
        },
        author_request("bob", 1),
    )
    .await;
    let reply = parse_tacacs_authorization_reply(&clear).unwrap();
    // Authorization is independent of authentication exchanges: the NAS
    // trusted via the shared secret asserts an existing realm user, so a
    // different existing user passes even after authenticating as alice.
    assert_eq!(reply.status, qid_network::tacacs::AUTHOR_STATUS_PASS_ADD);
}

#[tokio::test]
async fn authentication_history_does_not_change_authorization() {
    let repo = test_repo_with_user("auth-history", "alice", "alice-pass").await;
    add_user(&repo, "bob", "bob-pass").await;
    let (addr, _shutdown) = start_tacacs(repo).await;
    let mut stream = tokio::time::timeout(IO_TIMEOUT, TcpStream::connect(addr))
        .await
        .unwrap()
        .unwrap();
    // The first request negotiates single-connect so every session
    // reuses this connection (RFC 8907 section 4.3).
    let mut first = true;
    for (user, password, session_id) in [
        ("alice", "alice-pass", 0xe100_0001u32),
        ("bob", "bob-pass", 0xe100_0002u32),
    ] {
        let header = if first {
            first = false;
            authen_header_sc(session_id, 1, 0)
        } else {
            authen_header(session_id, 1, 0)
        };
        let (_reply_header, clear) =
            roundtrip(&mut stream, &header, pap_start(user, password)).await;
        let reply = parse_tacacs_authentication_reply(&clear).unwrap();
        assert_eq!(
            reply.status,
            qid_network::tacacs::AUTHEN_STATUS_PASS,
            "PAP login for {user} must pass"
        );
    }
    let (_reply_header, clear) = roundtrip(
        &mut stream,
        &TacacsHeader {
            version: 0xc1,
            tacacs_type: TacacsType::Authorization,
            sequence_number: 3,
            flags: 0,
            session_id: 0xe100_0003,
            length: 0,
        },
        author_request("alice", 1),
    )
    .await;
    let reply = parse_tacacs_authorization_reply(&clear).unwrap();
    assert_eq!(reply.status, qid_network::tacacs::AUTHOR_STATUS_PASS_ADD);
    // A failed authentication attempt on the connection does not change a
    // following authorization outcome.
    let (_reply_header, clear) = roundtrip(
        &mut stream,
        &authen_header(0xe100_0004, 1, 0),
        pap_start("bob", "wrong-pass"),
    )
    .await;
    let reply = parse_tacacs_authentication_reply(&clear).unwrap();
    assert_eq!(reply.status, qid_network::tacacs::AUTHEN_STATUS_FAIL);
    let (_reply_header, clear) = roundtrip(
        &mut stream,
        &TacacsHeader {
            version: 0xc1,
            tacacs_type: TacacsType::Authorization,
            sequence_number: 5,
            flags: 0,
            session_id: 0xe100_0005,
            length: 0,
        },
        author_request("alice", 1),
    )
    .await;
    let reply = parse_tacacs_authorization_reply(&clear).unwrap();
    assert_eq!(reply.status, qid_network::tacacs::AUTHOR_STATUS_PASS_ADD);
}

#[tokio::test]
async fn without_negotiation_mid_auth_second_session_closes() {
    let repo = test_repo_with_user("no-bind", "alice", "alice-pass").await;
    add_user(&repo, "bob", "bob-pass").await;
    let (addr, _shutdown) = start_tacacs(repo.clone()).await;
    let mut stream = tokio::time::timeout(IO_TIMEOUT, TcpStream::connect(addr))
        .await
        .unwrap()
        .unwrap();
    let session_a = 0x7000_0001;
    let session_b = 0x7000_0002;
    // Session A leaves a pending password challenge: no flag, so the
    // connection is bound to A.
    let (_reply_header, clear) = roundtrip(
        &mut stream,
        &authen_header(session_a, 1, 0),
        ascii_start("alice"),
    )
    .await;
    let reply = parse_tacacs_authentication_reply(&clear).unwrap();
    assert_eq!(reply.status, qid_network::tacacs::AUTHEN_STATUS_GETPASS);
    // Session B interleaves before A ends: refused without a reply as B.
    // A wrong password would increment bob's counter if dispatched.
    write_request(
        &mut stream,
        &authen_header(session_b, 1, 0),
        pap_start("bob", "wrong-pass"),
    )
    .await;
    expect_closed(
        &mut stream,
        "second session_id mid-auth without negotiation must close without reply",
    )
    .await;
    let bob = repo
        .get_user_by_id("bob")
        .await
        .unwrap()
        .expect("seeded user exists");
    assert_eq!(
        bob.failed_login_attempts, 0,
        "refused session B must never reach the password check"
    );
}

#[tokio::test]
async fn negotiated_mid_auth_interleave_proceeds() {
    let repo = test_repo_with_user("bound-negotiated", "alice", "alice-pass").await;
    add_user(&repo, "bob", "bob-pass").await;
    let (addr, _shutdown) = start_tacacs(repo).await;
    let mut stream = tokio::time::timeout(IO_TIMEOUT, TcpStream::connect(addr))
        .await
        .unwrap()
        .unwrap();
    let session_a = 0x7000_0011;
    let session_b = 0x7000_0012;
    // First request negotiates reuse, so a second session may interleave
    // while A is still pending (RFC 8907 section 4.3).
    let (_reply_header, clear) = roundtrip(
        &mut stream,
        &authen_header_sc(session_a, 1, 0),
        ascii_start("alice"),
    )
    .await;
    let reply = parse_tacacs_authentication_reply(&clear).unwrap();
    assert_eq!(reply.status, qid_network::tacacs::AUTHEN_STATUS_GETPASS);
    let (_reply_header, clear) = roundtrip(
        &mut stream,
        &authen_header(session_b, 1, 0),
        pap_start("bob", "bob-pass"),
    )
    .await;
    let reply = parse_tacacs_authentication_reply(&clear).unwrap();
    assert_eq!(
        reply.status,
        qid_network::tacacs::AUTHEN_STATUS_PASS,
        "negotiated session B must proceed while session A is pending"
    );
    let (_reply_header, clear) = roundtrip(
        &mut stream,
        &authen_header(session_a, 3, 0),
        ascii_continue("alice-pass"),
    )
    .await;
    let reply = parse_tacacs_authentication_reply(&clear).unwrap();
    assert_eq!(
        reply.status,
        qid_network::tacacs::AUTHEN_STATUS_PASS,
        "bound session A must still complete after the interleave"
    );
}
