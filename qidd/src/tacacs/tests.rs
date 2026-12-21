use super::*;
use qid_core::models::{PasswordCredential, User};
use qid_network::{
    TacacsAccountingRequest, TacacsAuthenticationContinue, TacacsAuthenticationStart,
    TacacsAuthorizationRequest, encode_tacacs_accounting_request,
    encode_tacacs_authentication_continue, encode_tacacs_authentication_start,
    encode_tacacs_authorization_request, parse_tacacs_accounting_reply,
    parse_tacacs_authentication_reply, parse_tacacs_authorization_reply,
};
use std::time::Duration;
use tokio::net::TcpStream;

const SECRET: &[u8] = b"tacacs-test-secret";
const IO_TIMEOUT: Duration = Duration::from_secs(5);

async fn test_repo_with_user(name: &str, user_name: &str, password: &str) -> Arc<AnyRepository> {
    let dir = tempfile::Builder::new()
        .prefix(&format!("qid-tacacs-{name}-"))
        .tempdir()
        .expect("temporary state directory");
    // Keep the directory alive for the test via a leaked path: the
    // file-backed repository owns its path, and the tempdir would
    // otherwise be removed while the server still uses it. Instead use
    // an in-memory file path inside the tempdir and forget cleanup until
    // process exit; test tempdirs are bounded by the test run.
    let store_path = dir.keep().join("store.json");
    let repo = Arc::new(
        AnyRepository::connect(store_path.to_str().expect("valid store path"))
            .await
            .expect("repository should initialize"),
    );
    repo.create_user(&User {
        id: user_name.to_string(),
        realm_id: "corp".to_string(),
        email: Some(user_name.to_string()),
        email_verified: true,
        display_name: Some(user_name.to_string()),
        failed_login_attempts: 0,
        locked_until: None,
        org: None,
    })
    .await
    .unwrap();
    repo.store_password_credential(&PasswordCredential {
        user_id: user_name.to_string(),
        hash: qid_crypto::hash_password_with_params(
            password,
            &qid_crypto::Argon2idParams::new(8, 1, 1),
        )
        .unwrap(),
        algorithm: "argon2id".into(),
    })
    .await
    .unwrap();
    repo
}

fn test_contexts() -> BTreeMap<String, Arc<dyn PasswordCredentials>> {
    let mut contexts: BTreeMap<String, Arc<dyn PasswordCredentials>> = BTreeMap::new();
    contexts.insert(
        "corp".to_string(),
        Arc::new(qid_crypto::CredentialContext::unpeppered(
            qid_crypto::Argon2idParams::new(8, 1, 1),
        )),
    );
    contexts
}

fn test_password_policy() -> PasswordPolicy {
    PasswordPolicy::from_config(&qid_core::config::PasswordConfig::default())
}

struct BlockingPasswordCredentials {
    started: std::sync::Mutex<Option<oneshot::Sender<()>>>,
    release: Arc<std::sync::Barrier>,
}

#[async_trait::async_trait]
impl PasswordCredentials for BlockingPasswordCredentials {
    async fn prepare(&self, plaintext: &str) -> qid_core::QidResult<String> {
        Ok(plaintext.to_string())
    }

    fn hash(&self, plaintext: &str) -> qid_core::QidResult<String> {
        Ok(plaintext.to_string())
    }

    fn verify(&self, _plaintext: &str, _credential: &PasswordCredential) -> (bool, bool) {
        if let Some(started) = self
            .started
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .take()
        {
            let _ = started.send(());
        }
        self.release.wait();
        (false, false)
    }
}

async fn add_user(repo: &Arc<AnyRepository>, user_name: &str, password: &str) {
    repo.create_user(&User {
        id: user_name.to_string(),
        realm_id: "corp".to_string(),
        email: Some(user_name.to_string()),
        email_verified: true,
        display_name: Some(user_name.to_string()),
        failed_login_attempts: 0,
        locked_until: None,
        org: None,
    })
    .await
    .unwrap();
    repo.store_password_credential(&PasswordCredential {
        user_id: user_name.to_string(),
        hash: qid_crypto::hash_password_with_params(
            password,
            &qid_crypto::Argon2idParams::new(8, 1, 1),
        )
        .unwrap(),
        algorithm: "argon2id".into(),
    })
    .await
    .unwrap();
}

async fn start_tacacs(repo: Arc<AnyRepository>) -> (std::net::SocketAddr, oneshot::Sender<()>) {
    start_tacacs_with_max(repo, 15).await
}

/// Accepting sink that captures every accepted record for assertions.
#[derive(Default)]
struct CapturingTacacsSink {
    records: Arc<std::sync::Mutex<Vec<String>>>,
}

impl AccountingLineSink for CapturingTacacsSink {
    fn record(
        &self,
        line: String,
    ) -> std::pin::Pin<Box<dyn Future<Output = qid_core::QidResult<()>> + Send + '_>> {
        self.records
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push(line);
        Box::pin(std::future::ready(Ok(())))
    }
}

struct FailingTacacsSink;

impl AccountingLineSink for FailingTacacsSink {
    fn record(
        &self,
        _: String,
    ) -> std::pin::Pin<Box<dyn Future<Output = qid_core::QidResult<()>> + Send + '_>> {
        Box::pin(std::future::ready(Err(qid_core::QidError::Internal {
            message: "test sink failure".into(),
        })))
    }
}

fn accepting_sink() -> Arc<dyn AccountingLineSink> {
    Arc::new(CapturingTacacsSink::default())
}

async fn start_tacacs_with_max(
    repo: Arc<AnyRepository>,
    max_priv_lvl: u8,
) -> (std::net::SocketAddr, oneshot::Sender<()>) {
    start_tacacs_with_policy(repo, max_priv_lvl, test_password_policy(), accepting_sink()).await
}

async fn start_tacacs_with_policy(
    repo: Arc<AnyRepository>,
    max_priv_lvl: u8,
    policy: PasswordPolicy,
    sink: Arc<dyn AccountingLineSink>,
) -> (std::net::SocketAddr, oneshot::Sender<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (tx, rx) = oneshot::channel();
    tokio::spawn(serve_tacacs(
        listener,
        SECRET.to_vec(),
        "corp".to_string(),
        repo,
        test_contexts(),
        max_priv_lvl,
        Duration::from_secs(300),
        policy,
        sink,
        rx,
    ));
    (addr, tx)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn shutdown_drains_idle_and_inflight_connections_before_repository_close() {
    let dir = tempfile::tempdir().expect("temporary state directory");
    let store_path = dir.path().join("store.json");
    let store_path = store_path.to_str().expect("valid store path").to_string();
    let repo = Arc::new(
        AnyRepository::connect(&store_path)
            .await
            .expect("repository should initialize"),
    );
    add_user(&repo, "alice", "correct-horse").await;

    let (started, verify_started) = oneshot::channel();
    let release = Arc::new(std::sync::Barrier::new(2));
    let credentials: Arc<dyn PasswordCredentials> = Arc::new(BlockingPasswordCredentials {
        started: std::sync::Mutex::new(Some(started)),
        release: Arc::clone(&release),
    });
    let mut password_contexts = BTreeMap::new();
    password_contexts.insert("corp".to_string(), credentials);

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let (shutdown, receiver) = oneshot::channel();
    let server_repo = Arc::clone(&repo);
    let server = tokio::spawn(serve_tacacs(
        listener,
        SECRET.to_vec(),
        "corp".to_string(),
        server_repo,
        password_contexts,
        15,
        Duration::from_secs(300),
        test_password_policy(),
        accepting_sink(),
        receiver,
    ));
    let mut active_peer = TcpStream::connect(address).await.unwrap();
    let mut idle_peer = TcpStream::connect(address).await.unwrap();
    tokio::time::timeout(IO_TIMEOUT, async {
        while Arc::strong_count(&repo) < 4 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("both connection handlers should start");

    write_request(
        &mut active_peer,
        &authen_header(42, 1, 0),
        pap_start("alice", "wrong-password"),
    )
    .await;
    tokio::time::timeout(IO_TIMEOUT, verify_started)
        .await
        .expect("authentication should reach credential verification")
        .expect("verification start signal should arrive");

    shutdown.send(()).expect("server should still be running");
    expect_closed(&mut idle_peer, "shutdown should close the idle connection").await;
    assert!(
        !server.is_finished(),
        "shutdown must wait while the active authentication is in progress"
    );
    let release_verifier = Arc::clone(&release);
    tokio::task::spawn_blocking(move || release_verifier.wait())
        .await
        .expect("test should release credential verification");
    tokio::time::timeout(IO_TIMEOUT, server)
        .await
        .expect("server should join after authentication finishes")
        .expect("server task should not panic");

    let user = repo
        .get_user_by_email(&RealmId::from("corp"), "alice")
        .await
        .unwrap()
        .expect("user should remain stored");
    assert_eq!(user.failed_login_attempts, 1);
    assert_eq!(Arc::strong_count(&repo), 1);
    let repo = match Arc::try_unwrap(repo) {
        Ok(repo) => repo,
        Err(_) => panic!("connection handlers must release repository clones on shutdown"),
    };
    repo.close()
        .await
        .expect("repository should close after active storage work");

    let reopened = AnyRepository::connect(&store_path)
        .await
        .expect("repository should reopen after shutdown");
    let user = reopened
        .get_user_by_email(&RealmId::from("corp"), "alice")
        .await
        .unwrap()
        .expect("user should remain stored after reopen");
    assert_eq!(user.failed_login_attempts, 1);
    reopened
        .close()
        .await
        .expect("reopened repository should close");
}

fn authen_header(session_id: u32, seq_no: u8, body_len: u32) -> TacacsHeader {
    TacacsHeader {
        version: 0xc1,
        tacacs_type: TacacsType::Authentication,
        sequence_number: seq_no,
        flags: 0,
        session_id,
        length: body_len,
    }
}

/// First-request header that negotiates single-connect reuse (RFC 8907
/// section 4.3): only the FIRST request's flag matters.
fn authen_header_sc(session_id: u32, seq_no: u8, body_len: u32) -> TacacsHeader {
    let mut header = authen_header(session_id, seq_no, body_len);
    header.flags = qid_network::tacacs::FLAG_SINGLE_CONNECT;
    header
}

fn author_header(session_id: u32, seq_no: u8, flags: u8) -> TacacsHeader {
    TacacsHeader {
        version: 0xc1,
        tacacs_type: TacacsType::Authorization,
        sequence_number: seq_no,
        flags,
        session_id,
        length: 0,
    }
}

/// Send one request without waiting for a reply (for close assertions).
async fn write_request(stream: &mut TcpStream, header: &TacacsHeader, clear_body: Vec<u8>) {
    let obfuscated = tacacs_obfuscate_body(
        &clear_body,
        SECRET,
        header.session_id,
        header.version,
        header.sequence_number,
    )
    .unwrap();
    let mut wire_header = *header;
    wire_header.length = obfuscated.len() as u32;
    let mut wire = encode_tacacs_header(&wire_header);
    wire.extend_from_slice(&obfuscated);
    tokio::time::timeout(IO_TIMEOUT, stream.write_all(&wire))
        .await
        .unwrap()
        .unwrap();
}

/// Assert the server closed the connection: reading yields EOF or a
/// reset, never another reply byte. A timeout means it is still open.
async fn expect_closed(stream: &mut TcpStream, context: &str) {
    let mut probe = [0u8; 1];
    match tokio::time::timeout(IO_TIMEOUT, stream.read_exact(&mut probe)).await {
        Err(_) => panic!("{context}: connection still open (read timed out)"),
        Ok(Err(_)) => {}
        Ok(Ok(_)) => panic!("{context}: server sent a reply after the session closed"),
    }
}

// Simpler correct exchange helper used by all tests below.
async fn roundtrip(
    stream: &mut TcpStream,
    header: &TacacsHeader,
    clear_body: Vec<u8>,
) -> (TacacsHeader, Vec<u8>) {
    let obfuscated = tacacs_obfuscate_body(
        &clear_body,
        SECRET,
        header.session_id,
        header.version,
        header.sequence_number,
    )
    .unwrap();
    let mut header = *header;
    header.length = obfuscated.len() as u32;
    let mut wire = encode_tacacs_header(&header);
    wire.extend_from_slice(&obfuscated);
    tokio::time::timeout(IO_TIMEOUT, stream.write_all(&wire))
        .await
        .unwrap()
        .unwrap();
    let mut reply_header_bytes = [0u8; 12];
    tokio::time::timeout(IO_TIMEOUT, stream.read_exact(&mut reply_header_bytes))
        .await
        .unwrap()
        .unwrap();
    let reply_len = u32::from_be_bytes([
        reply_header_bytes[8],
        reply_header_bytes[9],
        reply_header_bytes[10],
        reply_header_bytes[11],
    ]) as usize;
    let mut reply_encrypted = vec![0u8; reply_len];
    if reply_len > 0 {
        tokio::time::timeout(IO_TIMEOUT, stream.read_exact(&mut reply_encrypted))
            .await
            .unwrap()
            .unwrap();
    }
    let mut full = reply_header_bytes.to_vec();
    full.extend_from_slice(&reply_encrypted);
    let reply_header = qid_network::parse_tacacs_header(&full).unwrap();
    let reply_clear = tacacs_deobfuscate_body(
        &reply_encrypted,
        SECRET,
        reply_header.session_id,
        reply_header.version,
        reply_header.sequence_number,
    )
    .unwrap();
    (reply_header, reply_clear)
}

/// Privilege levels a conforming client derives: PASS_REPL replaces
/// the request arguments with the reply's; PASS_ADD combines them.
/// Both `priv-lvl=` and `priv-lvl*` forms count.
fn effective_priv_lvl(
    request_arguments: &[String],
    reply_status: u8,
    reply_arguments: &[String],
) -> Vec<u8> {
    let combined: Vec<&String> = if reply_status == qid_network::tacacs::AUTHOR_STATUS_PASS_REPL {
        reply_arguments.iter().collect()
    } else {
        request_arguments
            .iter()
            .chain(reply_arguments.iter())
            .collect()
    };
    combined
        .iter()
        .filter_map(|arg| {
            arg.strip_prefix("priv-lvl=")
                .or_else(|| arg.strip_prefix("priv-lvl*"))
                .and_then(|value| value.parse::<u8>().ok())
        })
        .collect()
}

fn pap_start(user: &str, password: &str) -> Vec<u8> {
    encode_tacacs_authentication_start(&TacacsAuthenticationStart {
        action: 1,
        privilege_level: 1,
        authentication_type: qid_network::tacacs::AUTHEN_TYPE_PAP,
        authentication_service: qid_network::tacacs::AUTHEN_SVC_LOGIN,
        user: user.to_string(),
        port: String::new(),
        remote_address: String::new(),
        data: password.as_bytes().to_vec(),
    })
    .unwrap()
}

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
fn accounting_test_body(user: &str, arguments: Vec<String>) -> Vec<u8> {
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

fn accounting_test_reply_status(clear: &[u8]) -> u8 {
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

fn author_request(user: &str, privilege_level: u8) -> Vec<u8> {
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

fn ascii_start(user: &str) -> Vec<u8> {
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

fn ascii_continue(user_msg: &str) -> Vec<u8> {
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
