use super::*;
use qid_core::models::{PasswordCredential, User};
use qid_core::tenant::RealmId;
use qid_network::{
    TacacsAccountingRequest, TacacsAuthenticationContinue, TacacsAuthenticationStart,
    TacacsAuthorizationRequest, encode_tacacs_accounting_request,
    encode_tacacs_authentication_continue, encode_tacacs_authentication_start,
    encode_tacacs_authorization_request, parse_tacacs_accounting_reply,
    parse_tacacs_authentication_reply, parse_tacacs_authorization_reply,
};
use qid_storage::prelude::*;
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

mod accounting;
mod auth;
mod authorization;
mod sessions;
