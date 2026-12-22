use super::*;

#[tokio::test]
async fn pap_correct_password_passes() {
    let repo = test_repo_with_user("pap-pass", "alice", "correct-horse").await;
    let (addr, _shutdown) = start_tacacs(repo).await;
    let mut stream = tokio::time::timeout(IO_TIMEOUT, TcpStream::connect(addr))
        .await
        .unwrap()
        .unwrap();
    let session_id = 0x0102_0304;
    let header = authen_header(session_id, 1, 0);
    let (_reply_header, clear) =
        roundtrip(&mut stream, &header, pap_start("alice", "correct-horse")).await;
    let reply = parse_tacacs_authentication_reply(&clear).unwrap();
    assert_eq!(reply.status, qid_network::tacacs::AUTHEN_STATUS_PASS);
}

#[tokio::test]
async fn pap_wrong_password_fails() {
    let repo = test_repo_with_user("pap-fail", "bob", "right-password").await;
    let (addr, _shutdown) = start_tacacs(repo).await;
    let mut stream = tokio::time::timeout(IO_TIMEOUT, TcpStream::connect(addr))
        .await
        .unwrap()
        .unwrap();
    let header = authen_header(0x1111_2222, 1, 0);
    let (_reply_header, clear) =
        roundtrip(&mut stream, &header, pap_start("bob", "wrong-password")).await;
    let reply = parse_tacacs_authentication_reply(&clear).unwrap();
    assert_eq!(reply.status, qid_network::tacacs::AUTHEN_STATUS_FAIL);
}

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
async fn authorization_existing_user_within_ceiling() {
    let repo = test_repo_with_user("author-gate", "dave", "dave-pass").await;
    // Ceiling 15 passes the requested level 7 through unchanged.
    let (addr, _shutdown) = start_tacacs(repo).await;
    // Fresh connection without authentication passes when the asserted user
    // exists in the realm.
    let mut fresh = tokio::time::timeout(IO_TIMEOUT, TcpStream::connect(addr))
        .await
        .unwrap()
        .unwrap();
    let session_id = 0x5555_6666;
    let author_body = encode_tacacs_authorization_request(&TacacsAuthorizationRequest {
        authentication_method: qid_network::tacacs::AUTHOR_METH_TACACSPLUS,
        privilege_level: 7,
        authentication_type: qid_network::tacacs::AUTHEN_TYPE_PAP,
        authentication_service: qid_network::tacacs::AUTHEN_SVC_LOGIN,
        user: "dave".to_string(),
        port: String::new(),
        remote_address: String::new(),
        arguments: vec!["service=shell".to_string()],
    })
    .unwrap();
    let author_header = TacacsHeader {
        version: 0xc1,
        tacacs_type: TacacsType::Authorization,
        sequence_number: 1,
        flags: 0,
        session_id,
        length: 0,
    };
    let (_reply_header, clear) = roundtrip(&mut fresh, &author_header, author_body.clone()).await;
    let reply = parse_tacacs_authorization_reply(&clear).unwrap();
    assert_eq!(reply.status, qid_network::tacacs::AUTHOR_STATUS_PASS_ADD);
    assert!(reply.arguments.contains(&"priv-lvl=7".to_string()));

    // Authorization after PAP authentication on the connection passes the
    // same way: the decision depends only on realm existence, with
    // priv-lvl clamped to the ceiling (15 here, so the requested 7 passes
    // through).
    let mut authed = tokio::time::timeout(IO_TIMEOUT, TcpStream::connect(addr))
        .await
        .unwrap()
        .unwrap();
    let session_id = 0x7777_8888;
    // Negotiate single-connect so the later authorization reuses this
    // connection (RFC 8907 section 4.3).
    let (_reply_header, clear) = roundtrip(
        &mut authed,
        &authen_header_sc(session_id, 1, 0),
        pap_start("dave", "dave-pass"),
    )
    .await;
    let reply = parse_tacacs_authentication_reply(&clear).unwrap();
    assert_eq!(reply.status, qid_network::tacacs::AUTHEN_STATUS_PASS);
    let (_reply_header, clear) = roundtrip(
        &mut authed,
        &TacacsHeader {
            version: 0xc1,
            tacacs_type: TacacsType::Authorization,
            sequence_number: 3,
            flags: 0,
            session_id,
            length: 0,
        },
        author_body,
    )
    .await;
    let reply = parse_tacacs_authorization_reply(&clear).unwrap();
    assert_eq!(reply.status, qid_network::tacacs::AUTHOR_STATUS_PASS_ADD);
    assert!(reply.arguments.contains(&"service=shell".to_string()));
    assert!(reply.arguments.contains(&"priv-lvl=7".to_string()));
}

#[tokio::test]
async fn authorization_passes_for_other_existing_user() {
    let repo = test_repo_with_user("author-user", "alice", "alice-pass").await;
    add_user(&repo, "bob", "bob-pass").await;
    let (addr, _shutdown) = start_tacacs(repo).await;
    let mut stream = tokio::time::timeout(IO_TIMEOUT, TcpStream::connect(addr))
        .await
        .unwrap()
        .unwrap();
    let session_id = 0xaaaa_0001;
    // Negotiate single-connect so the later authorization reuses this
    // connection (RFC 8907 section 4.3).
    let (_reply_header, clear) = roundtrip(
        &mut stream,
        &authen_header_sc(session_id, 1, 0),
        pap_start("alice", "alice-pass"),
    )
    .await;
    let reply = parse_tacacs_authentication_reply(&clear).unwrap();
    assert_eq!(reply.status, qid_network::tacacs::AUTHEN_STATUS_PASS);
    let author_body = encode_tacacs_authorization_request(&TacacsAuthorizationRequest {
        authentication_method: qid_network::tacacs::AUTHOR_METH_TACACSPLUS,
        privilege_level: 1,
        authentication_type: qid_network::tacacs::AUTHEN_TYPE_PAP,
        authentication_service: qid_network::tacacs::AUTHEN_SVC_LOGIN,
        user: "bob".to_string(),
        port: String::new(),
        remote_address: String::new(),
        arguments: vec!["service=shell".to_string()],
    })
    .unwrap();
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
        author_body,
    )
    .await;
    let reply = parse_tacacs_authorization_reply(&clear).unwrap();
    assert_eq!(reply.status, qid_network::tacacs::AUTHOR_STATUS_PASS_ADD);
}

#[tokio::test]
async fn failed_authentication_does_not_change_authorization() {
    let repo = test_repo_with_user("author-clear", "alice", "alice-pass").await;
    add_user(&repo, "bob", "bob-pass").await;
    let (addr, _shutdown) = start_tacacs(repo).await;
    let mut stream = tokio::time::timeout(IO_TIMEOUT, TcpStream::connect(addr))
        .await
        .unwrap()
        .unwrap();
    let session_id = 0xbbbb_0002;
    // Negotiate single-connect so the later exchanges reuse this
    // connection (RFC 8907 section 4.3).
    let (_reply_header, clear) = roundtrip(
        &mut stream,
        &authen_header_sc(session_id, 1, 0),
        pap_start("alice", "alice-pass"),
    )
    .await;
    let reply = parse_tacacs_authentication_reply(&clear).unwrap();
    assert_eq!(reply.status, qid_network::tacacs::AUTHEN_STATUS_PASS);
    // A later failed login as another user does not change authorization:
    // the decision depends only on realm existence, so both existing
    // users still pass.
    let (_reply_header, clear) = roundtrip(
        &mut stream,
        &authen_header(session_id, 3, 0),
        pap_start("bob", "wrong-pass"),
    )
    .await;
    let reply = parse_tacacs_authentication_reply(&clear).unwrap();
    assert_eq!(reply.status, qid_network::tacacs::AUTHEN_STATUS_FAIL);
    for (user, seq) in [("alice", 5u8), ("bob", 7u8)] {
        let author_body = encode_tacacs_authorization_request(&TacacsAuthorizationRequest {
            authentication_method: qid_network::tacacs::AUTHOR_METH_TACACSPLUS,
            privilege_level: 1,
            authentication_type: qid_network::tacacs::AUTHEN_TYPE_PAP,
            authentication_service: qid_network::tacacs::AUTHEN_SVC_LOGIN,
            user: user.to_string(),
            port: String::new(),
            remote_address: String::new(),
            arguments: vec!["service=shell".to_string()],
        })
        .unwrap();
        let (_reply_header, clear) = roundtrip(
            &mut stream,
            &TacacsHeader {
                version: 0xc1,
                tacacs_type: TacacsType::Authorization,
                sequence_number: seq,
                flags: 0,
                session_id,
                length: 0,
            },
            author_body,
        )
        .await;
        let reply = parse_tacacs_authorization_reply(&clear).unwrap();
        assert_eq!(
            reply.status,
            qid_network::tacacs::AUTHOR_STATUS_PASS_ADD,
            "authorization for existing user {user} must pass"
        );
    }
}

#[tokio::test]
async fn authorization_clamps_priv_lvl_to_ceiling() {
    let repo = test_repo_with_user("author-clamp", "dave", "dave-pass").await;
    let (addr, _shutdown) = start_tacacs_with_max(repo, 1).await;
    let mut stream = tokio::time::timeout(IO_TIMEOUT, TcpStream::connect(addr))
        .await
        .unwrap()
        .unwrap();
    let session_id = 0xcccc_0003;
    // Negotiate single-connect so the later authorization reuses this
    // connection (RFC 8907 section 4.3).
    let (_reply_header, clear) = roundtrip(
        &mut stream,
        &authen_header_sc(session_id, 1, 0),
        pap_start("dave", "dave-pass"),
    )
    .await;
    let reply = parse_tacacs_authentication_reply(&clear).unwrap();
    assert_eq!(reply.status, qid_network::tacacs::AUTHEN_STATUS_PASS);
    let author_body = encode_tacacs_authorization_request(&TacacsAuthorizationRequest {
        authentication_method: qid_network::tacacs::AUTHOR_METH_TACACSPLUS,
        privilege_level: 15,
        authentication_type: qid_network::tacacs::AUTHEN_TYPE_PAP,
        authentication_service: qid_network::tacacs::AUTHEN_SVC_LOGIN,
        user: "dave".to_string(),
        port: String::new(),
        remote_address: String::new(),
        arguments: vec!["service=shell".to_string(), "priv-lvl=15".to_string()],
    })
    .unwrap();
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
        author_body,
    )
    .await;
    let reply = parse_tacacs_authorization_reply(&clear).unwrap();
    // Arguments were modified, so replacement semantics are required;
    // PASS_ADD would leave the request's priv-lvl=15 authorized.
    assert_eq!(reply.status, qid_network::tacacs::AUTHOR_STATUS_PASS_REPL);
    assert!(reply.arguments.contains(&"service=shell".to_string()));
    assert!(reply.arguments.contains(&"priv-lvl=1".to_string()));
    assert!(!reply.arguments.contains(&"priv-lvl=15".to_string()));
    assert_eq!(
        effective_priv_lvl(
            &["service=shell".to_string(), "priv-lvl=15".to_string()],
            reply.status,
            &reply.arguments,
        ),
        vec![1],
        "effective authorization after client combination is the granted level"
    );
}

#[tokio::test]
async fn authorization_optional_priv_lvl_separator_cannot_bypass_ceiling() {
    let repo = test_repo_with_user("author-optional", "dave", "dave-pass").await;
    let (addr, _shutdown) = start_tacacs_with_max(repo, 1).await;
    let mut stream = tokio::time::timeout(IO_TIMEOUT, TcpStream::connect(addr))
        .await
        .unwrap()
        .unwrap();
    let session_id = 0xcccc_0004;
    // Negotiate single-connect so the later authorization reuses this
    // connection (RFC 8907 section 4.3).
    let (_reply_header, clear) = roundtrip(
        &mut stream,
        &authen_header_sc(session_id, 1, 0),
        pap_start("dave", "dave-pass"),
    )
    .await;
    let reply = parse_tacacs_authentication_reply(&clear).unwrap();
    assert_eq!(reply.status, qid_network::tacacs::AUTHEN_STATUS_PASS);
    let request_arguments = vec!["service=shell".to_string(), "priv-lvl*15".to_string()];
    let author_body = encode_tacacs_authorization_request(&TacacsAuthorizationRequest {
        authentication_method: qid_network::tacacs::AUTHOR_METH_TACACSPLUS,
        privilege_level: 1,
        authentication_type: qid_network::tacacs::AUTHEN_TYPE_PAP,
        authentication_service: qid_network::tacacs::AUTHEN_SVC_LOGIN,
        user: "dave".to_string(),
        port: String::new(),
        remote_address: String::new(),
        arguments: request_arguments.clone(),
    })
    .unwrap();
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
        author_body,
    )
    .await;
    let reply = parse_tacacs_authorization_reply(&clear).unwrap();
    assert_eq!(reply.status, qid_network::tacacs::AUTHOR_STATUS_PASS_REPL);
    assert!(!reply.arguments.contains(&"priv-lvl*15".to_string()));
    assert_eq!(
        effective_priv_lvl(&request_arguments, reply.status, &reply.arguments),
        vec![1],
        "optional priv-lvl*15 must not survive into the effective authorization"
    );
}

#[tokio::test]
async fn authorization_explicit_lower_priv_lvl_is_not_elevated() {
    let repo = test_repo_with_user("author-lower", "dave", "dave-pass").await;
    let (addr, _shutdown) = start_tacacs_with_max(repo, 1).await;
    let mut stream = tokio::time::timeout(IO_TIMEOUT, TcpStream::connect(addr))
        .await
        .unwrap()
        .unwrap();
    let session_id = 0xcccc_0005;
    // Negotiate single-connect so the later authorization reuses this
    // connection (RFC 8907 section 4.3).
    let (_reply_header, clear) = roundtrip(
        &mut stream,
        &authen_header_sc(session_id, 1, 0),
        pap_start("dave", "dave-pass"),
    )
    .await;
    let reply = parse_tacacs_authentication_reply(&clear).unwrap();
    assert_eq!(reply.status, qid_network::tacacs::AUTHEN_STATUS_PASS);
    let request_arguments = vec!["service=shell".to_string(), "priv-lvl=0".to_string()];
    let author_body = encode_tacacs_authorization_request(&TacacsAuthorizationRequest {
        authentication_method: qid_network::tacacs::AUTHOR_METH_TACACSPLUS,
        privilege_level: 15,
        authentication_type: qid_network::tacacs::AUTHEN_TYPE_PAP,
        authentication_service: qid_network::tacacs::AUTHEN_SVC_LOGIN,
        user: "dave".to_string(),
        port: String::new(),
        remote_address: String::new(),
        arguments: request_arguments.clone(),
    })
    .unwrap();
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
        author_body,
    )
    .await;
    let reply = parse_tacacs_authorization_reply(&clear).unwrap();
    assert_eq!(reply.status, qid_network::tacacs::AUTHOR_STATUS_PASS_REPL);
    assert_eq!(
        effective_priv_lvl(&request_arguments, reply.status, &reply.arguments),
        vec![0],
        "an explicit priv-lvl=0 must be assigned 0, never elevated to the ceiling or header level"
    );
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

#[tokio::test]
async fn locked_account_fails_even_with_correct_password() {
    let repo = test_repo_with_user("locked-user", "alice", "alice-pass").await;
    let user = repo
        .get_user_by_id("alice")
        .await
        .unwrap()
        .expect("seeded user exists");
    let mut locked = user.clone();
    locked.failed_login_attempts = 1;
    locked.locked_until = Some(qid_core::util::now_seconds() + 3600);
    repo.update_user(&locked, Some("corp")).await.unwrap();
    let (addr, _shutdown) = start_tacacs(repo).await;
    let mut stream = tokio::time::timeout(IO_TIMEOUT, TcpStream::connect(addr))
        .await
        .unwrap()
        .unwrap();
    let (_reply_header, clear) = roundtrip(
        &mut stream,
        &authen_header(0xdddd_0004, 1, 0),
        pap_start("alice", "alice-pass"),
    )
    .await;
    let reply = parse_tacacs_authentication_reply(&clear).unwrap();
    assert_eq!(reply.status, qid_network::tacacs::AUTHEN_STATUS_FAIL);
}

#[tokio::test]
async fn wrong_password_increments_failed_attempts() {
    let repo = test_repo_with_user("fail-count", "alice", "alice-pass").await;
    let (addr, _shutdown) = start_tacacs(Arc::clone(&repo)).await;
    let mut stream = tokio::time::timeout(IO_TIMEOUT, TcpStream::connect(addr))
        .await
        .unwrap()
        .unwrap();
    let (_reply_header, clear) = roundtrip(
        &mut stream,
        &authen_header(0xeeee_0005, 1, 0),
        pap_start("alice", "wrong-pass"),
    )
    .await;
    let reply = parse_tacacs_authentication_reply(&clear).unwrap();
    assert_eq!(reply.status, qid_network::tacacs::AUTHEN_STATUS_FAIL);
    let user = repo
        .get_user_by_id("alice")
        .await
        .unwrap()
        .expect("seeded user exists");
    assert_eq!(user.failed_login_attempts, 1);
}

#[tokio::test]
async fn repeated_failures_lock_the_account() {
    let repo = test_repo_with_user("lock-count", "alice", "alice-pass").await;
    let policy = test_password_policy();
    let (addr, _shutdown) =
        start_tacacs_with_policy(repo.clone(), 15, policy, accepting_sink()).await;
    let mut stream = tokio::time::timeout(IO_TIMEOUT, TcpStream::connect(addr))
        .await
        .unwrap()
        .unwrap();
    let mut session_id = 0xf000_0001u32;
    // Negotiate single-connect on the first request so the repeated
    // failures reuse this connection (RFC 8907 section 4.3).
    let mut first = true;
    for _ in 0..policy.max_failed_attempts {
        let header = if first {
            first = false;
            authen_header_sc(session_id, 1, 0)
        } else {
            authen_header(session_id, 1, 0)
        };
        let (_reply_header, clear) =
            roundtrip(&mut stream, &header, pap_start("alice", "wrong-pass")).await;
        let reply = parse_tacacs_authentication_reply(&clear).unwrap();
        assert_eq!(reply.status, qid_network::tacacs::AUTHEN_STATUS_FAIL);
        session_id = session_id.wrapping_add(1);
    }
    let user = repo
        .get_user_by_id("alice")
        .await
        .unwrap()
        .expect("seeded user exists");
    assert!(user.locked_until.is_some());
    assert_eq!(user.failed_login_attempts, policy.max_failed_attempts);
}
