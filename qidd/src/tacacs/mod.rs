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
mod tests;
