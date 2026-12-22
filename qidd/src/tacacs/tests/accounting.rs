use super::*;

#[tokio::test]
async fn accounting_returns_success() {
    let repo = test_repo_with_user("acct", "erin", "erin-pass").await;
    let (addr, _shutdown) = start_tacacs(repo).await;
    let mut stream = tokio::time::timeout(IO_TIMEOUT, TcpStream::connect(addr))
        .await
        .unwrap()
        .unwrap();
    let body = encode_tacacs_accounting_request(&TacacsAccountingRequest {
        flags: qid_network::tacacs::ACCT_FLAG_START,
        authentication_method: qid_network::tacacs::AUTHOR_METH_TACACSPLUS,
        privilege_level: 1,
        authentication_type: qid_network::tacacs::AUTHEN_TYPE_PAP,
        authentication_service: qid_network::tacacs::AUTHEN_SVC_LOGIN,
        user: "erin".to_string(),
        port: String::new(),
        remote_address: String::new(),
        arguments: vec!["task-id=1".to_string()],
    })
    .unwrap();
    let header = TacacsHeader {
        version: 0xc1,
        tacacs_type: TacacsType::Accounting,
        sequence_number: 1,
        flags: 0,
        session_id: 0x9999_aaaa,
        length: 0,
    };
    let (_reply_header, clear) = roundtrip(&mut stream, &header, body).await;
    let reply = parse_tacacs_accounting_reply(&clear).unwrap();
    assert_eq!(reply.status, qid_network::tacacs::ACCT_STATUS_SUCCESS);
}

/// Shared accounting request body for the sink-behavior tests below.
/// Returns the encoded body without `unwrap`/`expect` so the new tests
/// stay within the workspace clippy gates.
pub(super) fn accounting_test_body(user: &str, arguments: Vec<String>) -> Vec<u8> {
    match encode_tacacs_accounting_request(&TacacsAccountingRequest {
        flags: qid_network::tacacs::ACCT_FLAG_START,
        authentication_method: qid_network::tacacs::AUTHOR_METH_TACACSPLUS,
        privilege_level: 1,
        authentication_type: qid_network::tacacs::AUTHEN_TYPE_PAP,
        authentication_service: qid_network::tacacs::AUTHEN_SVC_LOGIN,
        user: user.to_string(),
        port: "tty0".into(),
        remote_address: "10.0.0.1".into(),
        arguments,
    }) {
        Ok(body) => body,
        Err(error) => panic!("accounting test body must encode: {error:?}"),
    }
}

fn accounting_test_header() -> TacacsHeader {
    TacacsHeader {
        version: 0xc1,
        tacacs_type: TacacsType::Accounting,
        sequence_number: 1,
        flags: 0,
        session_id: 0x9999_aaab,
        length: 0,
    }
}

async fn accounting_test_stream(addr: std::net::SocketAddr) -> TcpStream {
    match tokio::time::timeout(IO_TIMEOUT, TcpStream::connect(addr)).await {
        Ok(Ok(stream)) => stream,
        Ok(Err(error)) => panic!("accounting test stream must connect: {error:?}"),
        Err(_) => panic!("accounting test stream must connect before timeout"),
    }
}

pub(super) fn accounting_test_reply_status(clear: &[u8]) -> u8 {
    match parse_tacacs_accounting_reply(clear) {
        Ok(reply) => reply.status,
        Err(error) => panic!("accounting test reply must parse: {error:?}"),
    }
}

#[tokio::test]
async fn accounting_sink_capture_replies_success() {
    let repo = test_repo_with_user("acct-sink-ok", "erin", "erin-pass").await;
    let sink = Arc::new(CapturingTacacsSink::default());
    let (addr, _shutdown) = start_tacacs_with_policy(
        repo,
        15,
        test_password_policy(),
        Arc::clone(&sink) as Arc<dyn AccountingLineSink>,
    )
    .await;
    let mut stream = accounting_test_stream(addr).await;
    let body = accounting_test_body("erin", vec!["task-id=1".to_string()]);
    let (_reply_header, clear) = roundtrip(&mut stream, &accounting_test_header(), body).await;
    assert_eq!(
        accounting_test_reply_status(&clear),
        qid_network::tacacs::ACCT_STATUS_SUCCESS
    );
    let records = match sink.records.lock() {
        Ok(records) => records,
        Err(_) => panic!("captured TACACS+ records must be readable"),
    };
    assert_eq!(records.len(), 1);
    let value: serde_json::Value = match serde_json::from_str(&records[0]) {
        Ok(value) => value,
        Err(error) => panic!("sink line must be JSON: {error:?}"),
    };
    assert_eq!(value["realm"], serde_json::json!("corp"));
    assert_eq!(value["user"], serde_json::json!("erin"));
    assert_eq!(value["arguments"], serde_json::json!(["task-id=1"]));
    assert_eq!(
        value["flags"],
        serde_json::json!(qid_network::tacacs::ACCT_FLAG_START)
    );
    assert_eq!(
        value["authen_method"],
        serde_json::json!(qid_network::tacacs::AUTHOR_METH_TACACSPLUS)
    );
    assert_eq!(value["priv_lvl"], serde_json::json!(1));
    assert_eq!(
        value["authen_type"],
        serde_json::json!(qid_network::tacacs::AUTHEN_TYPE_PAP)
    );
    assert_eq!(
        value["authen_service"],
        serde_json::json!(qid_network::tacacs::AUTHEN_SVC_LOGIN)
    );
    assert_eq!(value["port"], serde_json::json!("tty0"));
    assert_eq!(value["remote_address"], serde_json::json!("10.0.0.1"));
}

#[tokio::test]
async fn accounting_sink_failure_replies_error() {
    let repo = test_repo_with_user("acct-sink-err", "erin", "erin-pass").await;
    let sink: Arc<dyn AccountingLineSink> = Arc::new(FailingTacacsSink);
    let (addr, _shutdown) = start_tacacs_with_policy(repo, 15, test_password_policy(), sink).await;
    let mut stream = accounting_test_stream(addr).await;
    let body = accounting_test_body("erin", vec!["task-id=1".to_string()]);
    let (_reply_header, clear) = roundtrip(&mut stream, &accounting_test_header(), body).await;
    assert_eq!(
        accounting_test_reply_status(&clear),
        qid_network::tacacs::ACCT_STATUS_ERROR
    );
}

#[tokio::test]
async fn unencrypted_flag_closes_without_reply() {
    let repo = test_repo_with_user("unencrypted", "frank", "frank-pass").await;
    let (addr, _shutdown) = start_tacacs(repo).await;
    let mut stream = tokio::time::timeout(IO_TIMEOUT, TcpStream::connect(addr))
        .await
        .unwrap()
        .unwrap();
    let body = pap_start("frank", "frank-pass");
    let obfuscated = tacacs_obfuscate_body(&body, SECRET, 0xbbbb_cccc, 0xc1, 1).unwrap();
    let header = TacacsHeader {
        version: 0xc1,
        tacacs_type: TacacsType::Authentication,
        sequence_number: 1,
        flags: qid_network::tacacs::FLAG_UNENCRYPTED,
        session_id: 0xbbbb_cccc,
        length: obfuscated.len() as u32,
    };
    let mut wire = encode_tacacs_header(&header);
    wire.extend_from_slice(&obfuscated);
    tokio::time::timeout(IO_TIMEOUT, stream.write_all(&wire))
        .await
        .unwrap()
        .unwrap();
    let mut one = [0u8; 1];
    let result = tokio::time::timeout(IO_TIMEOUT, stream.read_exact(&mut one)).await;
    // Either the read times out with no bytes, errors, or returns EOF.
    match result {
        Err(_) => {}
        Ok(Err(_)) => {}
        Ok(Ok(_)) => panic!("server replied to unencrypted packet"),
    }
}
