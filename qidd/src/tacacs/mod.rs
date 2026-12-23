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
use qid_core::throttle::FailureBudget;
use qid_network::{
    AccountingLineSink, TacacsHeader, TacacsType, encode_tacacs_header, tacacs_deobfuscate_body,
    tacacs_obfuscate_body,
};
use qid_session::auth::PasswordPolicy;
use qid_storage::AnyRepository;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::{oneshot, watch};
use tokio::task::JoinSet;

mod authentication;
mod authorization;
mod dispatch;

use dispatch::{serve_accounting, serve_authentication, serve_authorization};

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

#[cfg(test)]
mod tests;
