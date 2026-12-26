use super::*;

#[tokio::test]
async fn locked_account_fails_even_with_correct_password() {
    let repo = test_repo_with_user("locked-user", "alice", "alice-pass").await;
    let user = repo
        .get_user_by_id("alice")
        .await
        .unwrap()
        .expect("seeded user exists");
    let credential = repo.get_password_credential(&user.id).await.unwrap();
    repo.finish_password_login(qid_storage::PasswordAttempt {
        selected: user,
        credential,
        now: qid_core::util::now_seconds(),
        outcome: qid_storage::PasswordOutcome::Failed {
            max_attempts: 1,
            lockout_seconds: 3600,
        },
    })
    .await
    .unwrap();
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
