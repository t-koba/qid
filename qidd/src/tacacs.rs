//! TACACS+ (RFC 8907) TCP listener.
//!
//! Connection model (RFC 8907 section 1): authentication and authorization are
//! independent exchanges with no protocol-level association; each packet is
//! keyed only by its header `session_id`. The shared secret identifies the
//! NAS, not a user: any client proving the secret may open a connection. This
//! listener keeps per-connection state only: pending ASCII logins keyed by
//! `session_id`. Authorization is independent of authentication exchanges
//! (RFC 8907 section 1): the NAS trusted via the realm shared secret asserts
//! a user and the asserted user must exist in the realm. Single-connect
//! (RFC 8907 section 4.3) is negotiated bilaterally on the first exchange:
//! the first reply always advertises `FLAG_SINGLE_CONNECT`, and reuse of the
//! connection for further sessions happens only when the client's first
//! request header already carried `FLAG_SINGLE_CONNECT`. Later replies keep
//! flags 0 and flags on later packets never change the negotiation. The
//! first header read is untimed so a slow dial-in still connects; once
//! single-connect is negotiated, later header reads use the configured
//! single-connect idle timeout and a timeout closes the connection.
//! Without negotiation the server answers exactly one session (multi-packet
//! authentication within that session still works) and then closes the
//! connection. The connection is bound to the first `session_id` seen:
//! packets carrying a different `session_id` are not dispatched and close
//! the connection without a reply.
//!
//! Served subset: PAP and ASCII authentication against realm users,
//! authorization as above with `priv-lvl` clamped to the configured ceiling,
//! and accounting flushed before SUCCESS via the shared bounded async stdout
//! queue. Its single writer provides no further persistence. A full queue,
//! per-record timeout or write failure returns ERROR.
//! Unencrypted-flag packets are
//! dropped and unknown packet types close the connection.

use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;
use std::time::Duration;

use qid_core::state::PasswordCredentials;
use qid_core::tenant::RealmId;
use qid_core::throttle::FailureBudget;
use qid_network::{
    AccountingLineSink, TacacsAccountingReply, TacacsAuthenticationReply,
    TacacsAuthenticationStart, TacacsAuthorizationReply, TacacsAuthorizationRequest, TacacsHeader,
    TacacsType, encode_tacacs_accounting_reply, encode_tacacs_authentication_reply,
    encode_tacacs_authorization_reply, encode_tacacs_header, parse_tacacs_accounting_request,
    parse_tacacs_authentication_continue, parse_tacacs_authentication_start,
    parse_tacacs_authorization_request, tacacs_deobfuscate_body, tacacs_obfuscate_body,
};
use qid_session::auth::{Authenticator, PasswordPolicy};
use qid_storage::AnyRepository;
use qid_storage::prelude::*;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::{oneshot, watch};
use tokio::task::JoinSet;

const REPLY_VERSION: u8 = 0xc1;

enum Pending {
    AwaitingUser,
    AwaitingPass(String),
}

/// Serve TACACS+ on `listener` until `shutdown` fires.
///
/// Mirrors the `serve_radsec` accept style: a single accept loop that spawns
/// one task per TCP connection. Each connection serves sequential packets
/// with per-connection authentication state only. On shutdown, socket waits
/// are interrupted while in-flight request processing drains before return.
#[allow(clippy::too_many_arguments)]
pub async fn serve_tacacs(
    listener: TcpListener,
    secret: Vec<u8>,
    realm_id: String,
    repo: Arc<AnyRepository>,
    password_contexts: BTreeMap<String, Arc<dyn PasswordCredentials>>,
    max_priv_lvl: u8,
    single_connect_idle_timeout: Duration,
    password_policy: PasswordPolicy,
    accounting_sink: Arc<dyn AccountingLineSink>,
    mut shutdown: oneshot::Receiver<()>,
) {
    let secret: Arc<[u8]> = Arc::from(secret);
    // Per-listener realm budget, separate from the HTTP session limiter.
    // Persistent per-account lockout is still shared through the user record.
    let failure_budget = Arc::new(FailureBudget::new());
    let (connections_shutdown, connection_shutdown) = watch::channel(false);
    let mut connections = JoinSet::new();
    loop {
        tokio::select! {
            biased;
            _ = &mut shutdown => {
                // Stop accepting and wake idle network reads without cancelling
                // repository work in progress. Join every connection first.
                drop(listener);
                let _ = connections_shutdown.send(true);
                while let Some(result) = connections.join_next().await {
                    if let Err(error) = result
                        && !error.is_cancelled()
                    {
                        tracing::warn!("TACACS+ connection task failed during shutdown");
                    }
                }
                return;
            }
            Some(result) = connections.join_next(), if !connections.is_empty() => {
                if let Err(error) = result
                    && !error.is_cancelled()
                {
                    tracing::warn!("TACACS+ connection task failed");
                }
            }
            accepted = listener.accept() => {
                let Ok((socket, _peer)) = accepted else {
                    continue;
                };
                let secret = Arc::clone(&secret);
                let realm_id = realm_id.clone();
                let repo = Arc::clone(&repo);
                let password_contexts = password_contexts.clone();
                let failure_budget = Arc::clone(&failure_budget);
                let accounting_sink = Arc::clone(&accounting_sink);
                let connection_shutdown = connection_shutdown.clone();
                connections.spawn(async move {
                    handle_connection(
                        socket,
                        &secret,
                        &realm_id,
                        &repo,
                        &password_contexts,
                        max_priv_lvl,
                        single_connect_idle_timeout,
                        password_policy,
                        &failure_budget,
                        accounting_sink,
                        connection_shutdown,
                    )
                    .await;
                });
            }
        }
    }
}

async fn read_exact_or_shutdown<R>(
    reader: &mut R,
    buffer: &mut [u8],
    shutdown: &mut watch::Receiver<bool>,
) -> bool
where
    R: AsyncRead + Unpin,
{
    if *shutdown.borrow() {
        return false;
    }
    tokio::select! {
        biased;
        _ = shutdown.changed() => false,
        result = reader.read_exact(buffer) => result.is_ok(),
    }
}

async fn write_response_or_shutdown<W>(
    writer: &mut W,
    response: &[u8],
    shutdown: &mut watch::Receiver<bool>,
) -> bool
where
    W: AsyncWrite + Unpin,
{
    if *shutdown.borrow() {
        return false;
    }
    tokio::select! {
        biased;
        _ = shutdown.changed() => false,
        result = async {
            writer.write_all(response).await?;
            writer.flush().await
        } => result.is_ok(),
    }
}

#[allow(clippy::too_many_arguments)]
async fn handle_connection(
    socket: tokio::net::TcpStream,
    secret: &[u8],
    realm_id: &str,
    repo: &Arc<AnyRepository>,
    password_contexts: &BTreeMap<String, Arc<dyn PasswordCredentials>>,
    max_priv_lvl: u8,
    single_connect_idle_timeout: Duration,
    password_policy: PasswordPolicy,
    failure_budget: &Arc<FailureBudget>,
    accounting_sink: Arc<dyn AccountingLineSink>,
    mut shutdown: watch::Receiver<bool>,
) {
    let (mut reader, mut writer) = socket.into_split();
    let mut pending: HashMap<u32, Pending> = HashMap::new();
    let mut first_reply = true;
    // RFC 8907 section 4.3: single-connect is negotiated bilaterally. The
    // server always advertises `FLAG_SINGLE_CONNECT` on its first reply, but
    // reuse only happens when the client's FIRST request header carried the
    // flag. Captured once below; flags on later packets never change it.
    let mut first_packet = true;
    let mut negotiated = false;
    // Without negotiation the connection is bound to the first session_id
    // seen: at most one session may proceed on the socket, so a second
    // session interleaved mid-authentication is never dispatched.
    let mut bound_session: Option<u32> = None;
    // Set once the first reply (which carries FLAG_SINGLE_CONNECT) is sent,
    // and only when the client negotiated reuse: it gates the idle timeout
    // for later header reads.
    let mut single_connect = false;

    loop {
        let Some(header_bytes) = read_request_header(
            &mut reader,
            &mut shutdown,
            single_connect,
            single_connect_idle_timeout,
        )
        .await
        else {
            return;
        };
        let Some(request_header) = decode_request_header(&header_bytes) else {
            return;
        };
        if !bind_request_session(
            &request_header,
            &mut first_packet,
            &mut negotiated,
            &mut bound_session,
        ) {
            return;
        }
        if request_header.flags & qid_network::tacacs::FLAG_UNENCRYPTED != 0 {
            return;
        }
        let Some(encrypted) = read_request_body(&mut reader, &mut shutdown, &request_header).await
        else {
            return;
        };
        if !validate_request_framing(&header_bytes, &encrypted) {
            return;
        }
        let Some(clear) = deobfuscate_request_body(&encrypted, secret, &request_header) else {
            return;
        };
        let reply_sequence = request_header.sequence_number.wrapping_add(1);
        let reply_flags = if first_reply {
            qid_network::tacacs::FLAG_SINGLE_CONNECT
        } else {
            0
        };
        let reply_for = reply_encoder(secret, &request_header, reply_sequence, reply_flags);

        let keep_open = match request_header.tacacs_type {
            TacacsType::Authentication => {
                serve_authentication(
                    request_header.session_id,
                    &clear,
                    &mut pending,
                    repo,
                    password_contexts,
                    realm_id,
                    password_policy,
                    failure_budget,
                    &mut writer,
                    &mut shutdown,
                    &reply_for,
                    &mut first_reply,
                    &mut single_connect,
                    negotiated,
                )
                .await
            }
            TacacsType::Authorization => {
                serve_authorization(
                    &clear,
                    repo,
                    realm_id,
                    max_priv_lvl,
                    &mut writer,
                    &mut shutdown,
                    &reply_for,
                    &mut first_reply,
                    &mut single_connect,
                    negotiated,
                )
                .await
            }
            TacacsType::Accounting => {
                serve_accounting(
                    &clear,
                    realm_id,
                    &accounting_sink,
                    &mut writer,
                    &mut shutdown,
                    &reply_for,
                    &mut first_reply,
                    &mut single_connect,
                    negotiated,
                )
                .await
            }
            TacacsType::Other(_) => false,
        };
        if !keep_open {
            return;
        }
    }
}

/// Read one 12-byte request header, applying the single-connect idle timeout
/// once reuse has been negotiated.
async fn read_request_header<R>(
    reader: &mut R,
    shutdown: &mut watch::Receiver<bool>,
    single_connect: bool,
    single_connect_idle_timeout: Duration,
) -> Option<[u8; 12]>
where
    R: AsyncRead + Unpin,
{
    let mut header_bytes = [0u8; 12];
    let header_read = if single_connect {
        tokio::time::timeout(
            single_connect_idle_timeout,
            read_exact_or_shutdown(reader, &mut header_bytes, shutdown),
        )
        .await
        .unwrap_or(false)
    } else {
        read_exact_or_shutdown(reader, &mut header_bytes, shutdown).await
    };
    header_read.then_some(header_bytes)
}

/// Bind the connection to the first session seen and decide whether a later
/// header may proceed.
fn bind_request_session(
    request_header: &TacacsHeader,
    first_packet: &mut bool,
    negotiated: &mut bool,
    bound_session: &mut Option<u32>,
) -> bool {
    if *first_packet {
        *negotiated = request_header.flags & qid_network::tacacs::FLAG_SINGLE_CONNECT != 0;
        *first_packet = false;
        *bound_session = Some(request_header.session_id);
        return true;
    }
    if !*negotiated && *bound_session != Some(request_header.session_id) {
        // Unnegotiated connections serve exactly the bound session.
        // Refuse to dispatch any other session_id: close without a
        // reply (fail closed), without creating pending state or
        // reaching the password check, like other framing errors.
        return false;
    }
    true
}

/// Read the request body announced by `request_header`.
async fn read_request_body<R>(
    reader: &mut R,
    shutdown: &mut watch::Receiver<bool>,
    request_header: &TacacsHeader,
) -> Option<Vec<u8>>
where
    R: AsyncRead + Unpin,
{
    if request_header.length > 65536 {
        return None;
    }
    let body_len = request_header.length as usize;
    let mut encrypted = vec![0u8; body_len];
    if body_len > 0 && !read_exact_or_shutdown(reader, &mut encrypted, shutdown).await {
        return None;
    }
    Some(encrypted)
}

/// Validate the framing with the codec once the full packet is present.
fn validate_request_framing(header_bytes: &[u8; 12], encrypted: &[u8]) -> bool {
    let mut full = Vec::with_capacity(12 + encrypted.len());
    full.extend_from_slice(header_bytes);
    full.extend_from_slice(encrypted);
    qid_network::parse_tacacs_header(&full).is_ok()
}

/// Decrypt the request body with the shared secret.
fn deobfuscate_request_body(
    encrypted: &[u8],
    secret: &[u8],
    request_header: &TacacsHeader,
) -> Option<Vec<u8>> {
    tacacs_deobfuscate_body(
        encrypted,
        secret,
        request_header.session_id,
        request_header.version,
        request_header.sequence_number,
    )
    .ok()
}

/// Build the encoder for replies to the current request.
fn reply_encoder<'a>(
    secret: &'a [u8],
    request_header: &'a TacacsHeader,
    reply_sequence: u8,
    reply_flags: u8,
) -> impl Fn(Vec<u8>) -> Option<Vec<u8>> + 'a {
    move |clear_body| {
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
            flags: reply_flags,
            session_id: request_header.session_id,
            length: obfuscated.len() as u32,
        };
        let mut wire = encode_tacacs_header(&header);
        wire.extend_from_slice(&obfuscated);
        Some(wire)
    }
}

/// This server only emits GETUSER/GETPASS continuations; any other status
/// (PASS/FAIL/ERROR, plus RESTART/FOLLOW which we never emit) completes the
/// session.
fn authentication_is_terminal(wire_body: &[u8]) -> bool {
    !matches!(
        wire_body.first().copied(),
        Some(
            qid_network::tacacs::AUTHEN_STATUS_GETDATA
                | qid_network::tacacs::AUTHEN_STATUS_GETUSER
                | qid_network::tacacs::AUTHEN_STATUS_GETPASS
        )
    )
}

/// Serve one authentication exchange and return whether the connection stays open.
#[allow(clippy::too_many_arguments)]
async fn serve_authentication<W, F>(
    session_id: u32,
    clear: &[u8],
    pending: &mut HashMap<u32, Pending>,
    repo: &Arc<AnyRepository>,
    password_contexts: &BTreeMap<String, Arc<dyn PasswordCredentials>>,
    realm_id: &str,
    password_policy: PasswordPolicy,
    failure_budget: &Arc<FailureBudget>,
    writer: &mut W,
    shutdown: &mut watch::Receiver<bool>,
    reply_for: &F,
    first_reply: &mut bool,
    single_connect: &mut bool,
    negotiated: bool,
) -> bool
where
    W: AsyncWrite + Unpin,
    F: Fn(Vec<u8>) -> Option<Vec<u8>>,
{
    let wire = handle_authentication(
        session_id,
        clear,
        pending,
        repo,
        password_contexts,
        realm_id,
        password_policy,
        failure_budget,
    )
    .await;
    let Some(wire_body) = wire else {
        return false;
    };
    let terminal = authentication_is_terminal(&wire_body);
    let Some(wire) = reply_for(wire_body) else {
        return false;
    };
    if !write_response_or_shutdown(writer, &wire, shutdown).await {
        return false;
    }
    *first_reply = false;
    *single_connect = negotiated;
    negotiated || !terminal
}

/// Serve one authorization exchange and return whether the connection stays open.
#[allow(clippy::too_many_arguments)]
async fn serve_authorization<W, F>(
    clear: &[u8],
    repo: &Arc<AnyRepository>,
    realm_id: &str,
    max_priv_lvl: u8,
    writer: &mut W,
    shutdown: &mut watch::Receiver<bool>,
    reply_for: &F,
    first_reply: &mut bool,
    single_connect: &mut bool,
    negotiated: bool,
) -> bool
where
    W: AsyncWrite + Unpin,
    F: Fn(Vec<u8>) -> Option<Vec<u8>>,
{
    let request = match parse_tacacs_authorization_request(clear) {
        Ok(request) => request,
        Err(_) => return false,
    };
    let (status, arguments) = if tacacs_user_exists(repo, realm_id, &request.user).await {
        authorization_pass(request, max_priv_lvl)
    } else {
        (qid_network::tacacs::AUTHOR_STATUS_FAIL, Vec::new())
    };
    let clear_body = match encode_tacacs_authorization_reply(&TacacsAuthorizationReply {
        status,
        server_msg: String::new(),
        data: Vec::new(),
        arguments,
    }) {
        Ok(body) => body,
        Err(_) => return false,
    };
    let Some(wire) = reply_for(clear_body) else {
        return false;
    };
    if !write_response_or_shutdown(writer, &wire, shutdown).await {
        return false;
    }
    *first_reply = false;
    *single_connect = negotiated;
    // Authorization is a single request/reply exchange: without
    // negotiation the session (and the connection) ends here.
    negotiated
}

/// Serve one accounting exchange and return whether the connection stays open.
#[allow(clippy::too_many_arguments)]
async fn serve_accounting<W, F>(
    clear: &[u8],
    realm_id: &str,
    accounting_sink: &Arc<dyn AccountingLineSink>,
    writer: &mut W,
    shutdown: &mut watch::Receiver<bool>,
    reply_for: &F,
    first_reply: &mut bool,
    single_connect: &mut bool,
    negotiated: bool,
) -> bool
where
    W: AsyncWrite + Unpin,
    F: Fn(Vec<u8>) -> Option<Vec<u8>>,
{
    let request = match parse_tacacs_accounting_request(clear) {
        Ok(request) => request,
        Err(_) => return false,
    };
    let line = serde_json::json!({
        "realm": realm_id,
        "user": request.user,
        "arguments": request.arguments,
        "flags": request.flags,
        "authen_method": request.authentication_method,
        "priv_lvl": request.privilege_level,
        "authen_type": request.authentication_type,
        "authen_service": request.authentication_service,
        "port": request.port,
        "remote_address": request.remote_address,
    })
    .to_string();
    let status = match accounting_sink.record(line).await {
        Ok(()) => qid_network::tacacs::ACCT_STATUS_SUCCESS,
        Err(_) => qid_network::tacacs::ACCT_STATUS_ERROR,
    };
    let clear_body = match encode_tacacs_accounting_reply(&TacacsAccountingReply {
        status,
        server_msg: String::new(),
        data: Vec::new(),
    }) {
        Ok(body) => body,
        Err(_) => return false,
    };
    let Some(wire) = reply_for(clear_body) else {
        return false;
    };
    if !write_response_or_shutdown(writer, &wire, shutdown).await {
        return false;
    }
    *first_reply = false;
    *single_connect = negotiated;
    // Accounting is a single request/reply exchange: without
    // negotiation the session (and the connection) ends here.
    negotiated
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

#[allow(clippy::too_many_arguments)]
async fn handle_authentication(
    session_id: u32,
    clear: &[u8],
    pending: &mut HashMap<u32, Pending>,
    repo: &Arc<AnyRepository>,
    password_contexts: &BTreeMap<String, Arc<dyn PasswordCredentials>>,
    realm_id: &str,
    password_policy: PasswordPolicy,
    failure_budget: &Arc<FailureBudget>,
) -> Option<Vec<u8>> {
    match pending.remove(&session_id) {
        Some(Pending::AwaitingUser) => continue_awaiting_user(session_id, clear, pending),
        Some(Pending::AwaitingPass(user)) => {
            continue_awaiting_password(
                user,
                clear,
                repo,
                password_contexts,
                realm_id,
                password_policy,
                failure_budget,
            )
            .await
        }
        None => {
            start_authentication(
                session_id,
                clear,
                pending,
                repo,
                password_contexts,
                realm_id,
                password_policy,
                failure_budget,
            )
            .await
        }
    }
}

fn continue_awaiting_user(
    session_id: u32,
    clear: &[u8],
    pending: &mut HashMap<u32, Pending>,
) -> Option<Vec<u8>> {
    match parse_tacacs_authentication_continue(clear) {
        Ok(continue_msg) => {
            let user = continue_msg.user_msg.clone();
            pending.insert(session_id, Pending::AwaitingPass(user));
            encode_tacacs_authentication_reply(&TacacsAuthenticationReply {
                status: qid_network::tacacs::AUTHEN_STATUS_GETPASS,
                flags: qid_network::tacacs::AUTHEN_FLAG_NOECHO,
                msg: "Password:".to_string(),
                data: Vec::new(),
            })
            .ok()
        }
        Err(_) => encode_tacacs_authentication_reply(&TacacsAuthenticationReply {
            status: qid_network::tacacs::AUTHEN_STATUS_FAIL,
            flags: 0,
            msg: String::new(),
            data: Vec::new(),
        })
        .ok(),
    }
}

async fn continue_awaiting_password(
    user: String,
    clear: &[u8],
    repo: &Arc<AnyRepository>,
    password_contexts: &BTreeMap<String, Arc<dyn PasswordCredentials>>,
    realm_id: &str,
    password_policy: PasswordPolicy,
    failure_budget: &Arc<FailureBudget>,
) -> Option<Vec<u8>> {
    match parse_tacacs_authentication_continue(clear) {
        Ok(continue_msg) => {
            let password = continue_msg.user_msg.clone();
            if verify_tacacs_password(
                repo,
                password_contexts,
                realm_id,
                &user,
                &password,
                password_policy,
                failure_budget,
            )
            .await
            {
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
        Err(_) => encode_tacacs_authentication_reply(&TacacsAuthenticationReply {
            status: qid_network::tacacs::AUTHEN_STATUS_FAIL,
            flags: 0,
            msg: String::new(),
            data: Vec::new(),
        })
        .ok(),
    }
}

#[allow(clippy::too_many_arguments)]
async fn start_authentication(
    session_id: u32,
    clear: &[u8],
    pending: &mut HashMap<u32, Pending>,
    repo: &Arc<AnyRepository>,
    password_contexts: &BTreeMap<String, Arc<dyn PasswordCredentials>>,
    realm_id: &str,
    password_policy: PasswordPolicy,
    failure_budget: &Arc<FailureBudget>,
) -> Option<Vec<u8>> {
    match parse_tacacs_authentication_start(clear) {
        Ok(start) => match start.authentication_type {
            t if t == qid_network::tacacs::AUTHEN_TYPE_PAP => {
                authenticate_pap(
                    start,
                    repo,
                    password_contexts,
                    realm_id,
                    password_policy,
                    failure_budget,
                )
                .await
            }
            t if t == qid_network::tacacs::AUTHEN_TYPE_ASCII => {
                start_ascii_authentication(session_id, start, pending)
            }
            _ => encode_tacacs_authentication_reply(&TacacsAuthenticationReply {
                status: qid_network::tacacs::AUTHEN_STATUS_FAIL,
                flags: 0,
                msg: String::new(),
                data: Vec::new(),
            })
            .ok(),
        },
        Err(_) => reject_unparsed_start(session_id, clear, pending),
    }
}

async fn authenticate_pap(
    start: TacacsAuthenticationStart,
    repo: &Arc<AnyRepository>,
    password_contexts: &BTreeMap<String, Arc<dyn PasswordCredentials>>,
    realm_id: &str,
    password_policy: PasswordPolicy,
    failure_budget: &Arc<FailureBudget>,
) -> Option<Vec<u8>> {
    let password = match String::from_utf8(start.data.clone()) {
        Ok(password) => password,
        Err(_) => {
            return encode_tacacs_authentication_reply(&TacacsAuthenticationReply {
                status: qid_network::tacacs::AUTHEN_STATUS_FAIL,
                flags: 0,
                msg: String::new(),
                data: Vec::new(),
            })
            .ok();
        }
    };
    if verify_tacacs_password(
        repo,
        password_contexts,
        realm_id,
        &start.user,
        &password,
        password_policy,
        failure_budget,
    )
    .await
    {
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

fn start_ascii_authentication(
    session_id: u32,
    start: TacacsAuthenticationStart,
    pending: &mut HashMap<u32, Pending>,
) -> Option<Vec<u8>> {
    if start.user.is_empty() {
        pending.insert(session_id, Pending::AwaitingUser);
        encode_tacacs_authentication_reply(&TacacsAuthenticationReply {
            status: qid_network::tacacs::AUTHEN_STATUS_GETUSER,
            flags: 0,
            msg: "Username:".to_string(),
            data: Vec::new(),
        })
        .ok()
    } else {
        pending.insert(session_id, Pending::AwaitingPass(start.user.clone()));
        encode_tacacs_authentication_reply(&TacacsAuthenticationReply {
            status: qid_network::tacacs::AUTHEN_STATUS_GETPASS,
            flags: qid_network::tacacs::AUTHEN_FLAG_NOECHO,
            msg: "Password:".to_string(),
            data: Vec::new(),
        })
        .ok()
    }
}

fn reject_unparsed_start(
    session_id: u32,
    clear: &[u8],
    pending: &mut HashMap<u32, Pending>,
) -> Option<Vec<u8>> {
    // Either a stray CONTINUE for an unknown/completed session_id or a
    // malformed START. A CONTINUE here means the session has no pending
    // state, so FAIL only that session and leave every other pending session
    // A body that is neither START nor CONTINUE is a malformed START.
    if parse_tacacs_authentication_continue(clear).is_ok() {
        pending.remove(&session_id);
    }
    encode_tacacs_authentication_reply(&TacacsAuthenticationReply {
        status: qid_network::tacacs::AUTHEN_STATUS_FAIL,
        flags: 0,
        msg: String::new(),
        data: Vec::new(),
    })
    .ok()
}

fn authorization_pass(request: TacacsAuthorizationRequest, max_priv_lvl: u8) -> (u8, Vec<String>) {
    // RFC 8907 §8.2: a priv-lvl argument states the
    // privilege level to be ASSIGNED, while the header
    // level is only the level authorization was
    // requested at. The assigned candidate is therefore
    // the mandatory `priv-lvl=` value when present,
    // else the optional `priv-lvl*` value (a client
    // may use it, so it bounds the grant), else the
    // header level. The ceiling may only lower the
    // candidate, never raise it above an explicit ask.
    let is_priv_lvl_arg =
        |arg: &String| arg.starts_with("priv-lvl=") || arg.starts_with("priv-lvl*");
    let explicit_level = request
        .arguments
        .iter()
        .filter_map(|arg| {
            arg.strip_prefix("priv-lvl=")
                .and_then(|value| value.parse::<u8>().ok())
        })
        .max();
    let optional_level = request
        .arguments
        .iter()
        .filter_map(|arg| {
            arg.strip_prefix("priv-lvl*")
                .and_then(|value| value.parse::<u8>().ok())
        })
        .max();
    let had_priv_arg = request.arguments.iter().any(is_priv_lvl_arg);
    let candidate = explicit_level
        .or(optional_level)
        .unwrap_or(request.privilege_level);
    let granted = candidate.min(max_priv_lvl);
    let mut arguments: Vec<String> = request
        .arguments
        .into_iter()
        .filter(|arg| !is_priv_lvl_arg(arg))
        .collect();
    arguments.push(format!("priv-lvl={granted}"));
    // We normalized the privilege arguments, so the
    // reply must replace the request's (PASS_REPL);
    // PASS_ADD would leave the client's original
    // level authorized alongside ours. PASS_ADD is
    // only accurate when nothing was modified: no
    // priv-lvl argument arrived and the granted level
    // equals the header level.
    let status = if had_priv_arg || granted != request.privilege_level {
        qid_network::tacacs::AUTHOR_STATUS_PASS_REPL
    } else {
        qid_network::tacacs::AUTHOR_STATUS_PASS_ADD
    };
    (status, arguments)
}

async fn find_tacacs_user(
    repo: &Arc<AnyRepository>,
    realm_id: &str,
    user_name: &str,
) -> Option<qid_core::models::User> {
    let realm = RealmId::from(realm_id);
    match repo.get_user_by_email(&realm, user_name).await {
        Ok(Some(user)) => Some(user),
        _ => match repo.list_users(&realm).await {
            // Login identifiers are the user id and email; display names
            // are not identifiers and are not accepted here.
            Ok(users) => users
                .into_iter()
                .find(|u| u.id == user_name || u.email.as_deref() == Some(user_name)),
            Err(_) => None,
        },
    }
}

async fn tacacs_user_exists(repo: &Arc<AnyRepository>, realm_id: &str, user_name: &str) -> bool {
    find_tacacs_user(repo, realm_id, user_name).await.is_some()
}

async fn verify_tacacs_password(
    repo: &Arc<AnyRepository>,
    contexts: &BTreeMap<String, Arc<dyn PasswordCredentials>>,
    realm_id: &str,
    user_name: &str,
    password: &str,
    password_policy: PasswordPolicy,
    failure_budget: &Arc<FailureBudget>,
) -> bool {
    let realm = RealmId::from(realm_id);
    let Some(user) = find_tacacs_user(repo, realm_id, user_name).await else {
        return false;
    };
    // Password login identifiers are emails: an id-only record cannot
    // authenticate, and the login below runs under the resolved email.
    let Some(email) = user.email.clone() else {
        return false;
    };
    let Some(context) = contexts.get(realm_id) else {
        return false;
    };
    let authenticator = Authenticator::new(
        Arc::clone(repo),
        password_policy,
        Arc::clone(failure_budget),
    )
    .with_credentials(Arc::clone(context));
    // Fail closed: any authentication error (unknown user, locked account,
    // spent realm budget, bad password, storage failure) is a TACACS+ FAIL.
    authenticator
        .authenticate_password(&realm, &email, password)
        .await
        .is_ok()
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
        let combined: Vec<&String> = if reply_status == qid_network::tacacs::AUTHOR_STATUS_PASS_REPL
        {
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
        let (_reply_header, clear) =
            roundtrip(&mut fresh, &author_header, author_body.clone()).await;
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
        let (addr, _shutdown) =
            start_tacacs_with_policy(repo, 15, test_password_policy(), sink).await;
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
}
