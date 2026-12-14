//! TACACS+ (RFC 8907) TCP listener.
//!
//! Served subset: PAP and ASCII authentication against realm users,
//! authorization gated on prior authentication with a `priv-lvl` echo, and
//! accounting logged before a success reply. Unencrypted-flag packets are
//! dropped and unknown packet types close the connection.

use std::collections::BTreeMap;
use std::sync::Arc;

use qid_core::state::PasswordCredentials;
use qid_core::tenant::RealmId;
use qid_network::{
    TacacsAccountingReply, TacacsAuthenticationReply, TacacsAuthorizationReply, TacacsHeader,
    TacacsType, encode_tacacs_accounting_reply, encode_tacacs_authentication_reply,
    encode_tacacs_authorization_reply, encode_tacacs_header, parse_tacacs_accounting_request,
    parse_tacacs_authentication_continue, parse_tacacs_authentication_start,
    parse_tacacs_authorization_request, tacacs_deobfuscate_body, tacacs_obfuscate_body,
};
use qid_storage::AnyRepository;
use qid_storage::prelude::*;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::oneshot;

const REPLY_VERSION: u8 = 0xc1;

enum Pending {
    AwaitingUser,
    AwaitingPass(String),
}

/// Serve TACACS+ on `listener` until `shutdown` fires.
///
/// Mirrors the `serve_radsec` accept style: a single accept loop that spawns
/// one task per TCP connection. Each connection serves sequential packets
/// with per-connection authentication state only.
pub async fn serve_tacacs(
    listener: TcpListener,
    secret: Vec<u8>,
    realm_id: String,
    repo: Arc<AnyRepository>,
    password_contexts: BTreeMap<String, Arc<dyn PasswordCredentials>>,
    mut shutdown: oneshot::Receiver<()>,
) {
    let secret: Arc<[u8]> = Arc::from(secret);
    loop {
        tokio::select! {
            biased;
            _ = &mut shutdown => return,
            accepted = listener.accept() => {
                let Ok((socket, _peer)) = accepted else {
                    continue;
                };
                let secret = Arc::clone(&secret);
                let realm_id = realm_id.clone();
                let repo = Arc::clone(&repo);
                let password_contexts = password_contexts.clone();
                tokio::spawn(async move {
                    handle_connection(socket, &secret, &realm_id, &repo, &password_contexts).await;
                });
            }
        }
    }
}

async fn handle_connection(
    socket: tokio::net::TcpStream,
    secret: &[u8],
    realm_id: &str,
    repo: &Arc<AnyRepository>,
    password_contexts: &BTreeMap<String, Arc<dyn PasswordCredentials>>,
) {
    let (mut reader, mut writer) = socket.into_split();
    let mut pending: Option<Pending> = None;
    let mut authenticated_user: Option<String> = None;

    loop {
        let mut header_bytes = [0u8; 12];
        if reader.read_exact(&mut header_bytes).await.is_err() {
            return;
        }
        let request_header = match decode_request_header(&header_bytes) {
            Some(header) => header,
            None => return,
        };
        if request_header.flags & qid_network::tacacs::FLAG_UNENCRYPTED != 0 {
            return;
        }
        if request_header.length > 65536 {
            return;
        }
        let body_len = request_header.length as usize;
        let mut encrypted = vec![0u8; body_len];
        if body_len > 0 && reader.read_exact(&mut encrypted).await.is_err() {
            return;
        }
        // Validate the framing with the codec once the full packet is present.
        let mut full = Vec::with_capacity(12 + body_len);
        full.extend_from_slice(&header_bytes);
        full.extend_from_slice(&encrypted);
        if qid_network::parse_tacacs_header(&full).is_err() {
            return;
        }
        let clear = match tacacs_deobfuscate_body(
            &encrypted,
            secret,
            request_header.session_id,
            request_header.version,
            request_header.sequence_number,
        ) {
            Ok(clear) => clear,
            Err(_) => return,
        };
        let reply_sequence = request_header.sequence_number.wrapping_add(1);
        let reply_for = |clear_body: Vec<u8>| -> Option<Vec<u8>> {
            let obfuscated = tacacs_obfuscate_body(
                &clear_body,
                secret,
                request_header.session_id,
                REPLY_VERSION,
                reply_sequence,
            )
            .ok()?;
            let header = TacacsHeader {
                version: REPLY_VERSION,
                tacacs_type: request_header.tacacs_type,
                sequence_number: reply_sequence,
                flags: 0,
                session_id: request_header.session_id,
                length: obfuscated.len() as u32,
            };
            let mut wire = encode_tacacs_header(&header);
            wire.extend_from_slice(&obfuscated);
            Some(wire)
        };

        match request_header.tacacs_type {
            TacacsType::Authentication => {
                let wire = handle_authentication(
                    &clear,
                    &mut pending,
                    &mut authenticated_user,
                    repo,
                    password_contexts,
                    realm_id,
                )
                .await;
                let Some(wire_body) = wire else {
                    return;
                };
                let Some(wire) = reply_for(wire_body) else {
                    return;
                };
                if writer.write_all(&wire).await.is_err() || writer.flush().await.is_err() {
                    return;
                }
            }
            TacacsType::Authorization => {
                let request = match parse_tacacs_authorization_request(&clear) {
                    Ok(request) => request,
                    Err(_) => return,
                };
                let (status, arguments) = if authenticated_user.is_some() {
                    let mut arguments = request.arguments.clone();
                    if !arguments.iter().any(|a| a.starts_with("priv-lvl=")) {
                        arguments.push(format!("priv-lvl={}", request.privilege_level));
                    }
                    (qid_network::tacacs::AUTHOR_STATUS_PASS_ADD, arguments)
                } else {
                    (qid_network::tacacs::AUTHOR_STATUS_FAIL, Vec::new())
                };
                let clear_body =
                    match encode_tacacs_authorization_reply(&TacacsAuthorizationReply {
                        status,
                        server_msg: String::new(),
                        data: Vec::new(),
                        arguments,
                    }) {
                        Ok(body) => body,
                        Err(_) => return,
                    };
                let Some(wire) = reply_for(clear_body) else {
                    return;
                };
                if writer.write_all(&wire).await.is_err() || writer.flush().await.is_err() {
                    return;
                }
            }
            TacacsType::Accounting => {
                let request = match parse_tacacs_accounting_request(&clear) {
                    Ok(request) => request,
                    Err(_) => return,
                };
                tracing::info!(
                    realm = %realm_id,
                    user = %request.user,
                    arguments = ?request.arguments,
                    "TACACS+ accounting request"
                );
                let clear_body = match encode_tacacs_accounting_reply(&TacacsAccountingReply {
                    status: qid_network::tacacs::ACCT_STATUS_SUCCESS,
                    server_msg: String::new(),
                    data: Vec::new(),
                }) {
                    Ok(body) => body,
                    Err(_) => return,
                };
                let Some(wire) = reply_for(clear_body) else {
                    return;
                };
                if writer.write_all(&wire).await.is_err() || writer.flush().await.is_err() {
                    return;
                }
            }
            TacacsType::Other(_) => return,
        }
    }
}

fn decode_request_header(bytes: &[u8; 12]) -> Option<TacacsHeader> {
    if bytes[0] != 0xc0 && bytes[0] != 0xc1 {
        return None;
    }
    Some(TacacsHeader {
        version: bytes[0],
        tacacs_type: TacacsType::from_byte(bytes[1]),
        sequence_number: bytes[2],
        flags: bytes[3],
        session_id: u32::from_be_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]),
        length: u32::from_be_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]),
    })
}

async fn handle_authentication(
    clear: &[u8],
    pending: &mut Option<Pending>,
    authenticated_user: &mut Option<String>,
    repo: &Arc<AnyRepository>,
    password_contexts: &BTreeMap<String, Arc<dyn PasswordCredentials>>,
    realm_id: &str,
) -> Option<Vec<u8>> {
    match pending.take() {
        Some(Pending::AwaitingUser) => match parse_tacacs_authentication_continue(clear) {
            Ok(continue_msg) => {
                let user = continue_msg.user_msg.clone();
                *pending = Some(Pending::AwaitingPass(user));
                encode_tacacs_authentication_reply(&TacacsAuthenticationReply {
                    status: qid_network::tacacs::AUTHEN_STATUS_GETPASS,
                    flags: 0,
                    msg: "Password:".to_string(),
                    data: Vec::new(),
                })
                .ok()
            }
            Err(_) => {
                *pending = None;
                encode_tacacs_authentication_reply(&TacacsAuthenticationReply {
                    status: qid_network::tacacs::AUTHEN_STATUS_FAIL,
                    flags: 0,
                    msg: String::new(),
                    data: Vec::new(),
                })
                .ok()
            }
        },
        Some(Pending::AwaitingPass(user)) => match parse_tacacs_authentication_continue(clear) {
            Ok(continue_msg) => {
                *pending = None;
                let password = continue_msg.user_msg.clone();
                if verify_tacacs_password(repo, password_contexts, realm_id, &user, &password).await
                {
                    *authenticated_user = Some(user);
                    encode_tacacs_authentication_reply(&TacacsAuthenticationReply {
                        status: qid_network::tacacs::AUTHEN_STATUS_PASS,
                        flags: 0,
                        msg: String::new(),
                        data: Vec::new(),
                    })
                    .ok()
                } else {
                    encode_tacacs_authentication_reply(&TacacsAuthenticationReply {
                        status: qid_network::tacacs::AUTHEN_STATUS_FAIL,
                        flags: 0,
                        msg: String::new(),
                        data: Vec::new(),
                    })
                    .ok()
                }
            }
            Err(_) => {
                *pending = None;
                encode_tacacs_authentication_reply(&TacacsAuthenticationReply {
                    status: qid_network::tacacs::AUTHEN_STATUS_FAIL,
                    flags: 0,
                    msg: String::new(),
                    data: Vec::new(),
                })
                .ok()
            }
        },
        None => match parse_tacacs_authentication_start(clear) {
            Ok(start) => match start.authentication_type {
                t if t == qid_network::tacacs::AUTHEN_TYPE_PAP => {
                    let password = match String::from_utf8(start.data.clone()) {
                        Ok(password) => password,
                        Err(_) => {
                            return encode_tacacs_authentication_reply(
                                &TacacsAuthenticationReply {
                                    status: qid_network::tacacs::AUTHEN_STATUS_FAIL,
                                    flags: 0,
                                    msg: String::new(),
                                    data: Vec::new(),
                                },
                            )
                            .ok();
                        }
                    };
                    if verify_tacacs_password(
                        repo,
                        password_contexts,
                        realm_id,
                        &start.user,
                        &password,
                    )
                    .await
                    {
                        *authenticated_user = Some(start.user.clone());
                        encode_tacacs_authentication_reply(&TacacsAuthenticationReply {
                            status: qid_network::tacacs::AUTHEN_STATUS_PASS,
                            flags: 0,
                            msg: String::new(),
                            data: Vec::new(),
                        })
                        .ok()
                    } else {
                        encode_tacacs_authentication_reply(&TacacsAuthenticationReply {
                            status: qid_network::tacacs::AUTHEN_STATUS_FAIL,
                            flags: 0,
                            msg: String::new(),
                            data: Vec::new(),
                        })
                        .ok()
                    }
                }
                t if t == qid_network::tacacs::AUTHEN_TYPE_ASCII => {
                    if start.user.is_empty() {
                        *pending = Some(Pending::AwaitingUser);
                        encode_tacacs_authentication_reply(&TacacsAuthenticationReply {
                            status: qid_network::tacacs::AUTHEN_STATUS_GETUSER,
                            flags: 0,
                            msg: "Username:".to_string(),
                            data: Vec::new(),
                        })
                        .ok()
                    } else {
                        *pending = Some(Pending::AwaitingPass(start.user.clone()));
                        encode_tacacs_authentication_reply(&TacacsAuthenticationReply {
                            status: qid_network::tacacs::AUTHEN_STATUS_GETPASS,
                            flags: 0,
                            msg: "Password:".to_string(),
                            data: Vec::new(),
                        })
                        .ok()
                    }
                }
                _ => encode_tacacs_authentication_reply(&TacacsAuthenticationReply {
                    status: qid_network::tacacs::AUTHEN_STATUS_FAIL,
                    flags: 0,
                    msg: String::new(),
                    data: Vec::new(),
                })
                .ok(),
            },
            Err(_) => encode_tacacs_authentication_reply(&TacacsAuthenticationReply {
                status: qid_network::tacacs::AUTHEN_STATUS_FAIL,
                flags: 0,
                msg: String::new(),
                data: Vec::new(),
            })
            .ok(),
        },
    }
}

async fn verify_tacacs_password(
    repo: &Arc<AnyRepository>,
    contexts: &BTreeMap<String, Arc<dyn PasswordCredentials>>,
    realm_id: &str,
    user_name: &str,
    password: &str,
) -> bool {
    let realm = RealmId::from(realm_id);
    let user = match repo.get_user_by_email(&realm, user_name).await {
        Ok(Some(user)) => Some(user),
        _ => match repo.list_users(&realm).await {
            // Login identifiers are the user id and email; display names
            // are not identifiers and are not accepted here.
            Ok(users) => users
                .into_iter()
                .find(|u| u.id == user_name || u.email.as_deref() == Some(user_name)),
            Err(_) => None,
        },
    };
    let Some(user) = user else {
        return false;
    };
    let credential = match repo.get_password_credential(&user.id).await {
        Ok(Some(credential)) => credential,
        _ => return false,
    };
    let Some(context) = contexts.get(realm_id) else {
        return false;
    };
    context.verify(password, &credential).0
}

#[cfg(test)]
mod tests {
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

    async fn test_repo_with_user(
        name: &str,
        user_name: &str,
        password: &str,
    ) -> Arc<AnyRepository> {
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

    async fn start_tacacs(repo: Arc<AnyRepository>) -> (std::net::SocketAddr, oneshot::Sender<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (tx, rx) = oneshot::channel();
        tokio::spawn(serve_tacacs(
            listener,
            SECRET.to_vec(),
            "corp".to_string(),
            repo,
            test_contexts(),
            rx,
        ));
        (addr, tx)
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
    async fn authorization_requires_prior_authentication() {
        let repo = test_repo_with_user("author-gate", "dave", "dave-pass").await;
        let (addr, _shutdown) = start_tacacs(repo).await;
        // Fresh connection without authentication must fail.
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
        let (_reply_header, clear) =
            roundtrip(&mut fresh, &author_header, author_body.clone()).await;
        let reply = parse_tacacs_authorization_reply(&clear).unwrap();
        assert_eq!(reply.status, qid_network::tacacs::AUTHOR_STATUS_FAIL);

        // Same connection after PAP authentication must pass with priv-lvl echo.
        let mut authed = tokio::time::timeout(IO_TIMEOUT, TcpStream::connect(addr))
            .await
            .unwrap()
            .unwrap();
        let session_id = 0x7777_8888;
        let (_reply_header, clear) = roundtrip(
            &mut authed,
            &authen_header(session_id, 1, 0),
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
}
