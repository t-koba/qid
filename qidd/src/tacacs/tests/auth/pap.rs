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
