//! Async network-AAA server runtime.
//!
//! Provides Tokio-based UDP and TCP listeners for RADIUS and TACACS+
//! respectively. The runtime reuses the wire-format helpers in
//! `qid_network` for parsing and constructing protocol messages; it
//! is intentionally a thin shim so adapters can plug in custom
//! authentication backends without depending on the protocol crates.
//!
//! ## RADIUS server components
//!
//! * **Authentication** — `run_radius_server` listens for Access-Request
//!   packets and responds with Access-Accept/Reject.
//! * **Accounting** — `run_radius_accounting_server` listens for
//!   Accounting-Request (code 4) packets and responds with
//!   Accounting-Response (code 5) after validation and a successful accounting flush.
//!   RADIUS and TACACS+ share a bounded async stdout queue and one writer.
//!   Overload, write failure or per-record timeout prevents success; there is
//!   no persistence beyond the stdout line.
//! * **CoA** — `run_radius_coa_server` listens for CoA-Request / Disconnect-
//!   Request (RFC 5176), validates authenticators, and returns NAKs with
//!   Error-Cause 406 because qid has no session-action handler.

use qid_core::{
    config::RadiusUdpDuplicateCacheConfig,
    error::{QidError, QidResult},
};
use std::{io::Write, net::SocketAddr, pin::Pin, sync::Arc, time::Duration};
use tokio::sync::oneshot;
use zeroize::Zeroize;

use crate::{
    EapCode, EapFrame, RADIUS_HEADER_LEN, RADIUS_MAX_ATTRIBUTE_VALUE_LEN, RADIUS_MAX_PACKET_LEN,
    RadiusAttribute, RadiusCode, RadiusPacket, encode_radius_packet, parse_eap_frame,
    parse_radius_packet_with_wire, radius_authenticator, radius_message_authenticator,
    radius_udp::{DATAGRAM_BUFFER_LEN, DuplicateRequestKey, RadiusUdpDuplicateCache},
    radius_v11::{RadiusV11Packet, encode_radius_v11_packet},
};
use qid_core::util::constant_time_eq;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RadiusAccessDecision {
    Accept {
        reply_message: String,
        session_timeout_seconds: Option<u32>,
    },
    Reject {
        reply_message: String,
    },
    /// Attributes in wire order as (type, value) pairs, with EAP fragments consecutive.
    Challenge {
        attributes: Vec<(u8, Vec<u8>)>,
    },
}

/// Transport context for a RADIUS Access-Request, separate from any user identity.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RadiusAccessRequestContext {
    /// Observed UDP source address and port, not an authenticated NAS identity.
    Udp(SocketAddr),
    /// SHA-256 of the authenticated and permitted RadSec client's DER leaf.
    Tls { peer_fingerprint: [u8; 32] },
}

/// A parsed request exposed to policy only after its transport's authentication gate.
#[derive(Clone, Copy)]
pub enum RadiusAccessRequest<'a> {
    Legacy(&'a RadiusPacket<'a>),
    V11(&'a RadiusV11Packet<'a>),
}

impl<'a> RadiusAccessRequest<'a> {
    pub fn attributes(self) -> &'a [RadiusAttribute<'a>] {
        match self {
            Self::Legacy(packet) => &packet.attributes,
            Self::V11(packet) => &packet.attributes,
        }
    }
}

type RadiusAccessFuture<'a> = Pin<Box<dyn Future<Output = RadiusAccessDecision> + Send + 'a>>;
type RadiusAccessCallback<'a> = dyn for<'r> Fn(
        RadiusAccessRequestContext,
        &'r str,
        RadiusAccessRequest<'r>,
    ) -> RadiusAccessFuture<'r>
    + Send
    + Sync
    + 'a;

/// Authorizes an Access-Request using its transport context, user name, and parsed request.
/// For EAP requests, `user_name` may be empty or unauthenticated peer identity;
/// authorization must rely on the authenticated method result instead.
pub type RadiusAccessAuthorizer = Arc<RadiusAccessCallback<'static>>;

async fn unconfigured_access_decision() -> RadiusAccessDecision {
    RadiusAccessDecision::Reject {
        reply_message: "RADIUS access policy is not configured".to_string(),
    }
}

/// Handle a single RADIUS Access-Request using the supplied shared secret.
/// Require a valid Message-Authenticator on every request so a username-based
/// authorizer never sees attributes an unauthenticated sender can alter, then
/// return a signed Access-Accept or Access-Reject.
pub async fn handle_radius_access_request(
    socket: &tokio::net::UdpSocket,
    peer: SocketAddr,
    request_bytes: Vec<u8>,
    shared_secret: &[u8],
) -> QidResult<()> {
    let encoded = handle_radius_access_request_bytes(&request_bytes, shared_secret).await?;
    socket
        .send_to(&encoded, peer)
        .await
        .map_err(|e| QidError::Internal {
            message: format!("RADIUS send_to failed: {e}"),
        })?;
    Ok(())
}

pub async fn handle_radius_access_request_with_authorizer(
    socket: &tokio::net::UdpSocket,
    peer: SocketAddr,
    request_bytes: Vec<u8>,
    shared_secret: &[u8],
    authorizer: &RadiusAccessCallback<'_>,
) -> QidResult<()> {
    let encoded = handle_radius_access_request_bytes_with_authorizer(
        &request_bytes,
        shared_secret,
        RadiusAccessRequestContext::Udp(peer),
        authorizer,
    )
    .await?;
    socket
        .send_to(&encoded, peer)
        .await
        .map_err(|e| QidError::Internal {
            message: format!("RADIUS send_to failed: {e}"),
        })?;
    Ok(())
}

/// Validate and answer a single RADIUS Access-Request packet.
pub async fn handle_radius_access_request_bytes(
    request_bytes: &[u8],
    shared_secret: &[u8],
) -> QidResult<Vec<u8>> {
    process_radius_access_request(request_bytes, shared_secret, |_, _| {
        Box::pin(unconfigured_access_decision())
    })
    .await
}

/// Validate and answer a RADIUS Access-Request with its supplied transport context.
/// The authorizer is called only after Message-Authenticator verification.
pub async fn handle_radius_access_request_bytes_with_authorizer(
    request_bytes: &[u8],
    shared_secret: &[u8],
    context: RadiusAccessRequestContext,
    authorizer: &RadiusAccessCallback<'_>,
) -> QidResult<Vec<u8>> {
    process_radius_access_request(request_bytes, shared_secret, |user_name, request| {
        authorizer(context, user_name, RadiusAccessRequest::Legacy(request))
    })
    .await
}

async fn process_radius_access_request(
    request_bytes: &[u8],
    shared_secret: &[u8],
    authorizer: impl for<'a> FnOnce(&'a str, &'a RadiusPacket<'a>) -> RadiusAccessFuture<'a>,
) -> QidResult<Vec<u8>> {
    let (request, _) = verify_radius_access_request(request_bytes, shared_secret)?;
    let (code, mut attributes) = access_response(
        &request.attributes,
        |user_name| authorizer(user_name, &request),
        std::convert::identity,
    )
    .await?;
    preserve_radius_proxy_state(&request.attributes, &mut attributes);
    encode_radius_response(
        request.identifier,
        &request.authenticator,
        code,
        attributes,
        shared_secret,
    )
}

/// Answer a RADIUS/1.1 Access-Request from an authenticated, pinned TLS peer.
pub async fn handle_radius_v11_access_request_with_authorizer(
    mut request: RadiusV11Packet<'_>,
    context: RadiusAccessRequestContext,
    authorizer: &RadiusAccessCallback<'_>,
) -> QidResult<Vec<u8>> {
    require_radius_v11_access_request(request.code, context)?;
    request.ignore_message_authenticator();
    let response_error = |error| QidError::Internal {
        message: format!("unable to build RADIUS/1.1 Access-Request reply: {error}"),
    };
    let (code, mut attributes) = access_response(
        &request.attributes,
        |user_name| authorizer(context, user_name, RadiusAccessRequest::V11(&request)),
        response_error,
    )
    .await?;
    preserve_radius_proxy_state(&request.attributes, &mut attributes);
    encode_radius_v11_response(request.token, code, attributes).map_err(response_error)
}

pub(crate) fn require_radius_v11_access_request(
    code: RadiusCode,
    context: RadiusAccessRequestContext,
) -> QidResult<()> {
    if code != RadiusCode::AccessRequest
        || !matches!(context, RadiusAccessRequestContext::Tls { .. })
    {
        return Err(QidError::BadRequest {
            message: "expected a RADIUS/1.1 Access-Request over TLS".into(),
        });
    }
    Ok(())
}

/// Copy the request's hop-by-hop Proxy-State values into its Access response.
/// RFC 2865 §2 requires them unchanged and in order; policy cannot choose these values.
pub fn preserve_radius_proxy_state(
    request_attributes: &[RadiusAttribute<'_>],
    response_attributes: &mut Vec<(u8, Vec<u8>)>,
) {
    response_attributes.retain(|(kind, _)| *kind != attrs::PROXY_STATE);
    response_attributes.extend(
        request_attributes
            .iter()
            .filter(|attribute| attribute.kind == attrs::PROXY_STATE)
            .map(|attribute| (attrs::PROXY_STATE, attribute.value.to_vec())),
    );
}

async fn access_response<'a>(
    attributes: &[RadiusAttribute<'a>],
    authorizer: impl FnOnce(&'a str) -> RadiusAccessFuture<'a>,
    response_error: impl FnOnce(QidError) -> QidError,
) -> QidResult<RadiusResponse> {
    let eap_frame = eap_request_frame(attributes)?;
    let eap_identifier = match eap_frame {
        Some(frame) if frame.code == EapCode::Request => {
            // RFC 3579 §2.6.2: role reversal is unsupported. Return the
            // recommended EAP-Response/Nak with no preferred method.
            let nak = vec![
                EapCode::Response.as_byte(),
                frame.identifier,
                0,
                6,
                crate::EapMethod::Nak.as_byte(),
                0,
            ];
            return Ok((RadiusCode::AccessReject, vec![(attrs::EAP_MESSAGE, nak)]));
        }
        Some(frame) if frame.code == EapCode::Response => Some(frame.identifier),
        Some(_) => {
            return Err(QidError::BadRequest {
                message: "Access-Request EAP-Message must contain EAP-Response".to_string(),
            });
        }
        None => None,
    };
    let user_name = attributes
        .iter()
        .find(|attr| attr.kind == attrs::USER_NAME)
        .and_then(|attr| std::str::from_utf8(attr.value).ok())
        .unwrap_or("");
    decide_radius_response(user_name, eap_identifier, authorizer)
        .await
        .map_err(response_error)
}

// Shared byte-entry gate: neither policy nor an EAP method sees an unverified request.
pub(crate) fn verify_radius_access_request<'a>(
    request_bytes: &'a [u8],
    shared_secret: &[u8],
) -> QidResult<(RadiusPacket<'a>, &'a [u8])> {
    let (request, wire) = parse_radius_packet_with_wire(request_bytes)?;
    if request.code != RadiusCode::AccessRequest {
        return Err(QidError::BadRequest {
            message: "not an Access-Request packet".to_string(),
        });
    }
    // RFC 2865 §4.1: the Access-Request Authenticator is a client nonce, not a MAC.
    verify_request_message_authenticator(
        shared_secret,
        wire,
        &request,
        &request.authenticator,
        true,
    )?;
    Ok((request, wire))
}

/// Extracted RADIUS accounting record (RFC 2866).
///
/// First occurrence wins for singular fields; all other attributes are
/// summarized by count so every accounting path records the same shape.
/// The full attribute list is kept verbatim so usage values (e.g.
/// Acct-Session-Time, Acct-Input/Output-Octets) survive extraction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RadiusAccountingRecord {
    pub user_name: Option<String>,
    pub acct_status_type: Option<u32>,
    pub acct_session_id: Option<String>,
    pub proxy_state_count: usize,
    pub attribute_count: usize,
    pub attributes: Vec<(u8, Vec<u8>)>,
}

/// Extract the accounting record from verified request attributes.
pub fn radius_accounting_record(attributes: &[RadiusAttribute<'_>]) -> RadiusAccountingRecord {
    let mut user_name: Option<String> = None;
    let mut acct_status_type: Option<u32> = None;
    let mut acct_session_id: Option<String> = None;
    for attribute in attributes {
        if attribute.kind == attrs::USER_NAME && user_name.is_none() {
            user_name = Some(String::from_utf8_lossy(attribute.value).into_owned());
        } else if attribute.kind == crate::radius_attrs::ACCT_STATUS_TYPE
            && acct_status_type.is_none()
        {
            acct_status_type = match attribute.value {
                [b0, b1, b2, b3] => Some(u32::from_be_bytes([*b0, *b1, *b2, *b3])),
                _ => None,
            };
        } else if attribute.kind == crate::radius_attrs::ACCT_SESSION_ID
            && acct_session_id.is_none()
        {
            acct_session_id = Some(String::from_utf8_lossy(attribute.value).into_owned());
        }
    }
    RadiusAccountingRecord {
        user_name,
        acct_status_type,
        acct_session_id,
        proxy_state_count: attributes
            .iter()
            .filter(|attribute| attribute.kind == attrs::PROXY_STATE)
            .count(),
        attribute_count: attributes.len(),
        attributes: attributes
            .iter()
            .map(|attribute| (attribute.kind, attribute.value.to_vec()))
            .collect(),
    }
}

/// Render record attributes for the log line. Known accounting fields
/// render as values (decimal for counters/timers, text for identifiers);
/// every other kind -- opaque Proxy-State/Class/vendor-specific data
/// included -- renders only as a redaction marker carrying its length, so
/// potentially sensitive bytes never reach routine logs. The record
/// itself keeps the verbatim attributes in-process. RFC 2868 tunnel
/// attributes carry a 1-octet Tag first: numeric tunnels render
/// "tag=<t>:<3-byte value>" (a bare 3-byte value renders plain), and
/// string tunnels render "tag=<t>:<text>" when the first octet is a
/// control byte marking the tag, otherwise the untagged text.
fn rendered_accounting_attributes(record: &RadiusAccountingRecord) -> Vec<(u8, String)> {
    use crate::radius_attrs as ra;
    record
        .attributes
        .iter()
        .map(|(kind, value)| {
            let rendered = match *kind {
                ra::ACCT_STATUS_TYPE
                | ra::ACCT_DELAY_TIME
                | ra::ACCT_INPUT_OCTETS
                | ra::ACCT_OUTPUT_OCTETS
                | ra::ACCT_SESSION_TIME
                | ra::ACCT_INPUT_PACKETS
                | ra::ACCT_OUTPUT_PACKETS
                | ra::ACCT_INPUT_GIGAWORDS
                | ra::ACCT_OUTPUT_GIGAWORDS
                | ra::ACCT_AUTHENTIC
                | ra::ACCT_LINK_COUNT
                | ra::NAS_PORT
                | ra::NAS_PORT_TYPE => match value.as_slice() {
                    [b0, b1, b2, b3] => u32::from_be_bytes([*b0, *b1, *b2, *b3]).to_string(),
                    _ => format!("<redacted {} bytes>", value.len()),
                },
                ra::TUNNEL_TYPE | ra::TUNNEL_MEDIUM_TYPE => match value.as_slice() {
                    [tag, b1, b2, b3] => {
                        format!("tag={tag}:{}", u32::from_be_bytes([0, *b1, *b2, *b3]))
                    }
                    [b1, b2, b3] => u32::from_be_bytes([0, *b1, *b2, *b3]).to_string(),
                    _ => format!("<redacted {} bytes>", value.len()),
                },
                ra::NAS_IP_ADDRESS | ra::FRAMED_IP_ADDRESS => match value.as_slice() {
                    [b0, b1, b2, b3] => format!("{b0}.{b1}.{b2}.{b3}"),
                    _ => format!("<redacted {} bytes>", value.len()),
                },
                attrs::USER_NAME
                | attrs::CALLED_STATION_ID
                | attrs::CALLING_STATION_ID
                | ra::NAS_IDENTIFIER
                | ra::ACCT_SESSION_ID
                | ra::ACCT_MULTI_SESSION_ID
                | ra::NAS_PORT_ID => String::from_utf8_lossy(value).into_owned(),
                ra::TUNNEL_CLIENT_ENDPOINT
                | ra::TUNNEL_SERVER_ENDPOINT
                | ra::TUNNEL_PRIVATE_GROUP_ID => match value.split_first() {
                    Some((tag, rest)) if *tag < 0x20 && !rest.is_empty() => {
                        format!("tag={tag}:{}", String::from_utf8_lossy(rest))
                    }
                    _ => String::from_utf8_lossy(value).into_owned(),
                },
                _ => format!("<redacted {} bytes>", value.len()),
            };
            (*kind, rendered)
        })
        .collect()
}

/// Accept one rendered record (without a trailing newline) before replying.
pub trait AccountingLineSink: Send + Sync {
    fn record(&self, line: String) -> Pin<Box<dyn Future<Output = QidResult<()>> + Send + '_>>;
}

/// Default accounting sink queue capacity (lines).
///
/// Paired with `qid_core::config::NetworkAaaProtocolConfig::accounting_sink_queue_capacity`
/// (default 1024): qid-core cannot depend on qid-network, so keep both defaults in sync.
/// Deployment policy lives in config; these consts only serve `stdout()`.
pub const ACCOUNTING_LINE_QUEUE_CAPACITY: usize = 1024;
/// Default accounting sink per-record timeout.
///
/// Paired with `qid_core::config::NetworkAaaProtocolConfig::accounting_sink_record_timeout_seconds`
/// (default 5s): qid-core cannot depend on qid-network, so keep both defaults in sync.
/// Deployment policy lives in config; this const only serves `stdout()`.
pub const ACCOUNTING_LINE_RECORD_TIMEOUT: Duration = Duration::from_secs(5);
type AccountingJob = (String, oneshot::Sender<QidResult<()>>);

/// Bounded stdout accounting sink fronted by a detached writer thread.
///
/// The writer runs on a dedicated OS thread (`qid-accounting-writer`) that blocks
/// in `Write`/`flush`. Dropping the sink or the Tokio runtime never waits for a
/// blocked write; process exit abandons the thread. A timeout stops waiting for
/// the flush, not the write: the line may appear later.
pub struct StdoutAccountingLineSink {
    queue: std::sync::Arc<AccountingJobQueue>,
    timeout: Duration,
}

struct AccountingJobQueue {
    state: std::sync::Mutex<AccountingJobQueueState>,
    not_empty: std::sync::Condvar,
}

struct AccountingJobQueueState {
    jobs: std::collections::VecDeque<AccountingJob>,
    capacity: usize,
    closed: bool,
}

enum AccountingEnqueue {
    Queued,
    Full,
    Closed,
}

impl AccountingJobQueue {
    fn new(capacity: usize) -> Self {
        Self {
            state: std::sync::Mutex::new(AccountingJobQueueState {
                jobs: std::collections::VecDeque::new(),
                capacity,
                closed: false,
            }),
            not_empty: std::sync::Condvar::new(),
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, AccountingJobQueueState> {
        match self.state.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        }
    }

    fn enqueue(&self, job: AccountingJob) -> AccountingEnqueue {
        let mut state = self.lock();
        if state.closed {
            return AccountingEnqueue::Closed;
        }
        if state.jobs.len() >= state.capacity {
            return AccountingEnqueue::Full;
        }
        state.jobs.push_back(job);
        drop(state);
        self.not_empty.notify_one();
        AccountingEnqueue::Queued
    }

    fn close(&self) {
        let mut state = self.lock();
        state.closed = true;
        drop(state);
        self.not_empty.notify_all();
    }

    fn dequeue(&self) -> Option<AccountingJob> {
        let mut state = self.lock();
        loop {
            if let Some(job) = state.jobs.pop_front() {
                return Some(job);
            }
            if state.closed {
                return None;
            }
            state = match self.not_empty.wait(state) {
                Ok(guard) => guard,
                Err(poisoned) => poisoned.into_inner(),
            };
        }
    }
}

impl StdoutAccountingLineSink {
    pub fn stdout() -> Self {
        Self::stdout_with(
            ACCOUNTING_LINE_QUEUE_CAPACITY,
            ACCOUNTING_LINE_RECORD_TIMEOUT,
        )
    }

    /// Build a stdout sink with operator-configured queue capacity and per-record timeout.
    pub fn stdout_with(capacity: usize, timeout: Duration) -> Self {
        Self::start(std::io::stdout(), capacity, timeout)
    }

    pub fn spawned(writer: impl Write + Send + 'static) -> Self {
        Self::start(
            writer,
            ACCOUNTING_LINE_QUEUE_CAPACITY,
            ACCOUNTING_LINE_RECORD_TIMEOUT,
        )
    }

    #[cfg(test)]
    pub(crate) fn spawned_with(
        writer: impl Write + Send + 'static,
        capacity: usize,
        timeout: Duration,
    ) -> Self {
        Self::start(writer, capacity, timeout)
    }

    fn start(writer: impl Write + Send + 'static, capacity: usize, timeout: Duration) -> Self {
        // The queue allocates only for jobs actually enqueued and the
        // capacity is a logical length cap, so any capacity is honored
        // exactly and construction never panics or preallocates. Zero
        // from a direct API caller means a rendezvous queue of one.
        let capacity = capacity.max(1);
        let queue = std::sync::Arc::new(AccountingJobQueue::new(capacity));
        let thread_queue = std::sync::Arc::clone(&queue);
        let spawned = std::thread::Builder::new()
            .name("qid-accounting-writer".to_string())
            .spawn(move || {
                let mut writer = writer;
                while let Some((mut line, ack)) = thread_queue.dequeue() {
                    line.push('\n');
                    let result = writer
                        .write_all(line.as_bytes())
                        .and_then(|_| writer.flush())
                        .map_err(|error| QidError::Internal {
                            message: format!("accounting sink write or flush failed: {error}"),
                        });
                    let _ = ack.send(result);
                }
            });
        // Detach the writer: dropping the sink or the runtime never waits for a
        // blocked write; process exit abandons the thread. If the OS refuses
        // the thread, close the queue so `record` reports "queue closed"
        // instead of hanging.
        if spawned.is_err() {
            queue.close();
        }
        Self { queue, timeout }
    }
}

impl Drop for StdoutAccountingLineSink {
    fn drop(&mut self) {
        self.queue.close();
    }
}

impl AccountingLineSink for StdoutAccountingLineSink {
    fn record(&self, line: String) -> Pin<Box<dyn Future<Output = QidResult<()>> + Send + '_>> {
        Box::pin(async move {
            let (tx, rx) = oneshot::channel();
            match self.queue.enqueue((line, tx)) {
                AccountingEnqueue::Queued => {}
                AccountingEnqueue::Full => {
                    return Err(QidError::Internal {
                        message: "accounting sink queue full".into(),
                    });
                }
                AccountingEnqueue::Closed => {
                    return Err(QidError::Internal {
                        message: "accounting sink queue closed".into(),
                    });
                }
            }
            tokio::time::timeout(self.timeout, rx)
                .await
                .map_err(|_| QidError::Internal {
                    message: "accounting sink timed out".into(),
                })?
                .map_err(|_| QidError::Internal {
                    message: "accounting sink writer dropped".into(),
                })?
        })
    }
}

impl RadiusAccountingRecord {
    /// Render the same JSON fields and opaque-attribute summaries on all transports.
    pub fn line(&self) -> String {
        let attributes: Vec<serde_json::Value> = rendered_accounting_attributes(self)
            .into_iter()
            .map(|(kind, value)| serde_json::json!({ "type": kind, "value": value }))
            .collect();
        serde_json::json!({
            "user_name": self.user_name,
            "acct_status_type": self.acct_status_type,
            "acct_session_id": self.acct_session_id,
            "proxy_state_count": self.proxy_state_count,
            "attribute_count": self.attribute_count,
            "attributes": attributes,
        })
        .to_string()
    }
}

/// Build the Accounting-Response for a RADIUS Accounting-Request packet (code 4).
/// Validates the request authenticator, accepts the record via the accounting
/// sink, and returns the encoded Accounting-Response (code 5). Sink failure
/// withholds the response.
pub async fn build_radius_accounting_response(
    request_bytes: &[u8],
    shared_secret: &[u8],
    sink: &dyn AccountingLineSink,
) -> QidResult<Vec<u8>> {
    let (request, wire) = parse_radius_packet_with_wire(request_bytes)?;
    if request.code != RadiusCode::AccountingRequest {
        return Err(QidError::BadRequest {
            message: "not an Accounting-Request packet".to_string(),
        });
    }
    // RFC 2869 §5.19 / RFC 3579 §3.3: Message-Authenticator MUST NOT appear
    // in Accounting-Request. Reject its presence before the MD5 check.
    if request
        .attributes
        .iter()
        .any(|attr| attr.kind == attrs::MESSAGE_AUTHENTICATOR)
    {
        return Err(QidError::BadRequest {
            message: "Message-Authenticator is not permitted in Accounting-Request".to_string(),
        });
    }
    verify_signed_request(shared_secret, wire, &request)?;
    let record = radius_accounting_record(&request.attributes);
    sink.record(record.line()).await?;
    // Build Accounting-Response. RFC 2866 \u00a72.1: Proxy-State attributes
    // are copied to the response unchanged and in order so a proxy can
    // route the response back to the originating NAS.
    let mut attributes = Vec::new();
    preserve_radius_proxy_state(&request.attributes, &mut attributes);
    encode_radius_response(
        request.identifier,
        &request.authenticator,
        RadiusCode::AccountingResponse,
        attributes,
        shared_secret,
    )
}

/// Handle a single RADIUS Accounting-Request packet (code 4).
/// Validates the request authenticator, records the accounting data,
/// and responds with Accounting-Response (code 5).
pub async fn handle_radius_accounting_request(
    socket: &tokio::net::UdpSocket,
    peer: std::net::SocketAddr,
    request_bytes: Vec<u8>,
    shared_secret: &[u8],
    sink: Arc<dyn AccountingLineSink>,
) -> QidResult<()> {
    let encoded =
        build_radius_accounting_response(&request_bytes, shared_secret, sink.as_ref()).await?;
    socket
        .send_to(&encoded, peer)
        .await
        .map_err(|e| QidError::Internal {
            message: format!("RADIUS accounting send_to failed: {e}"),
        })?;
    Ok(())
}

/// Build the CoA-NAK / Disconnect-NAK for a RADIUS CoA-Request /
/// Disconnect-Request packet (code 43/40).
/// Validates authenticators and returns the encoded NAK with Error-Cause 406.
pub fn build_radius_coa_response(request_bytes: &[u8], shared_secret: &[u8]) -> QidResult<Vec<u8>> {
    let (request, wire) = parse_radius_packet_with_wire(request_bytes)?;
    if request.code != RadiusCode::CoARequest && request.code != RadiusCode::DisconnectRequest {
        return Err(QidError::BadRequest {
            message: "not a CoA/Disconnect-Request packet".to_string(),
        });
    }
    // RFC 5176 §3.4: Message-Authenticator is optional in CoA/Disconnect-Request.
    // When present it is HMAC-MD5 over the packet with both the Authenticator
    // field and the attribute value zeroed; it is inserted before the MD5
    // Request Authenticator is computed, so validate it before the MD5 check.
    verify_request_message_authenticator(shared_secret, wire, &request, &[0; 16], false)?;
    verify_signed_request(shared_secret, wire, &request)?;
    let response_code = match request.code {
        RadiusCode::CoARequest => RadiusCode::CoANAK,
        RadiusCode::DisconnectRequest => RadiusCode::DisconnectNAK,
        _ => unreachable!("request code was validated above"),
    };
    let error_cause = 406u32.to_be_bytes(); // RFC 5176: Unsupported Extension.
    let mut response_attributes: Vec<_> = request
        .attributes
        .iter()
        .filter(|attribute| {
            attribute.kind == attrs::PROXY_STATE
                || (request.code == RadiusCode::CoARequest && attribute.kind == attrs::STATE)
        })
        .map(|attribute| (attribute.kind, attribute.value.to_vec()))
        .collect();
    response_attributes.push((attrs::ERROR_CAUSE, error_cause.to_vec()));
    encode_radius_response(
        request.identifier,
        &request.authenticator,
        response_code,
        response_attributes,
        shared_secret,
    )
}

/// Handle a single RADIUS CoA-Request / Disconnect-Request packet
/// (RFC 5176) via the shared [`build_radius_coa_response`] builder.
/// Validate authenticators, then return a NAK with Error-Cause 406
/// because this server has no session-action handler. Preserve required
/// Proxy-State attributes and CoA State attributes unchanged.
pub async fn handle_radius_coa_request(
    socket: &tokio::net::UdpSocket,
    peer: std::net::SocketAddr,
    request_bytes: Vec<u8>,
    shared_secret: &[u8],
) -> QidResult<()> {
    let encoded = build_radius_coa_response(&request_bytes, shared_secret)?;
    socket
        .send_to(&encoded, peer)
        .await
        .map_err(|e| QidError::Internal {
            message: format!("RADIUS CoA send_to failed: {e}"),
        })?;
    Ok(())
}

pub(crate) fn eap_request_frame(attributes: &[RadiusAttribute<'_>]) -> QidResult<Option<EapFrame>> {
    let mut eap = Vec::new();
    let mut found_eap = false;
    let mut ended_eap = false;
    for attribute in attributes {
        if attribute.kind == attrs::EAP_MESSAGE {
            if attribute.value.is_empty() {
                return Err(QidError::BadRequest {
                    message: "empty EAP-Message fragment in Access-Request".into(),
                });
            }
            if ended_eap {
                return Err(QidError::BadRequest {
                    message: "EAP-Message attributes must be consecutive".to_string(),
                });
            }
            found_eap = true;
            eap.extend_from_slice(attribute.value);
        } else if found_eap {
            ended_eap = true;
        }
    }
    if !found_eap {
        return Ok(None);
    }
    Ok(Some(parse_complete_eap_frame(&eap)?))
}

fn parse_complete_eap_frame(eap: &[u8]) -> QidResult<EapFrame> {
    let frame = parse_eap_frame(eap)?;
    if usize::from(frame.length) != eap.len() {
        return Err(QidError::BadRequest {
            message: "EAP-Message contains bytes beyond its declared frame".to_string(),
        });
    }
    Ok(frame)
}

type RadiusResponse = (RadiusCode, Vec<(u8, Vec<u8>)>);

async fn decide_radius_response<'a>(
    user_name: &'a str,
    eap_identifier: Option<u8>,
    authorizer: impl FnOnce(&'a str) -> RadiusAccessFuture<'a>,
) -> QidResult<RadiusResponse> {
    let decision = if user_name.is_empty() && eap_identifier.is_none() {
        RadiusAccessDecision::Reject {
            reply_message: "missing user-name".to_string(),
        }
    } else {
        authorizer(user_name).await
    };
    let (code, mut attributes, eap_code, reply_message) = match decision {
        RadiusAccessDecision::Accept {
            reply_message,
            session_timeout_seconds,
        } => {
            let mut attributes = Vec::new();
            if let Some(timeout) = session_timeout_seconds {
                // RFC 2865 §5.27: Session-Timeout is a 4-octet unsigned integer.
                attributes.push((attrs::SESSION_TIMEOUT, timeout.to_be_bytes().to_vec()));
            }
            (
                RadiusCode::AccessAccept,
                attributes,
                EapCode::Success,
                reply_message,
            )
        }
        RadiusAccessDecision::Reject { reply_message } => (
            RadiusCode::AccessReject,
            Vec::new(),
            EapCode::Failure,
            reply_message,
        ),
        RadiusAccessDecision::Challenge { attributes } => {
            if eap_identifier.is_some()
                && !attributes
                    .iter()
                    .any(|(kind, _)| *kind == attrs::EAP_MESSAGE)
            {
                return Err(QidError::BadRequest {
                    message: "Access-Challenge for an EAP request requires EAP-Message".to_string(),
                });
            }
            return Ok((RadiusCode::AccessChallenge, attributes));
        }
    };
    // RFC 3579 §3.1: send the EAP outcome instead of Reply-Message.
    attributes.push(match eap_identifier {
        Some(identifier) => (
            attrs::EAP_MESSAGE,
            vec![eap_code.as_byte(), identifier, 0, 4],
        ),
        None => (attrs::REPLY_MESSAGE, reply_message.into_bytes()),
    });
    Ok((code, attributes))
}

fn validate_access_challenge_state(attributes: &[(u8, Vec<u8>)]) -> QidResult<()> {
    let mut seen = false;
    for (kind, value) in attributes {
        if *kind != attrs::STATE {
            continue;
        }
        if seen {
            return Err(QidError::BadRequest {
                message: "duplicate State attribute in Access-Challenge".to_string(),
            });
        }
        if value.is_empty() {
            return Err(QidError::BadRequest {
                message: "empty State attribute in Access-Challenge".to_string(),
            });
        }
        seen = true;
    }
    Ok(())
}

fn validate_eap_challenge(attributes: &[(u8, Vec<u8>)]) -> QidResult<()> {
    let mut eap = Vec::new();
    let mut fragments = attributes
        .iter()
        .skip_while(|(kind, _)| *kind != attrs::EAP_MESSAGE);
    for (kind, fragment) in fragments.by_ref() {
        if *kind != attrs::EAP_MESSAGE {
            break;
        }
        if fragment.is_empty() {
            return Err(QidError::BadRequest {
                message: "empty EAP-Message fragment in Access-Challenge".to_string(),
            });
        }
        eap.extend_from_slice(fragment);
    }
    // RFC 3579 §3.1: EAP-Message fragments must be consecutive.
    if fragments.any(|(kind, _)| *kind == attrs::EAP_MESSAGE) {
        return Err(QidError::BadRequest {
            message: "non-consecutive EAP-Message fragments in Access-Challenge".to_string(),
        });
    }
    if parse_complete_eap_frame(&eap)?.code != EapCode::Request {
        return Err(QidError::BadRequest {
            message: "Access-Challenge EAP-Message must contain an EAP-Request".to_string(),
        });
    }
    Ok(())
}

/// Encode a RADIUS/1.1 response without a Message-Authenticator.
pub fn encode_radius_v11_response(
    token: [u8; 4],
    code: RadiusCode,
    mut attributes: Vec<(u8, Vec<u8>)>,
) -> QidResult<Vec<u8>> {
    attributes.retain(|(kind, _)| *kind != attrs::MESSAGE_AUTHENTICATOR);
    let encoded = (|| {
        if code == RadiusCode::AccessChallenge && prepare_access_challenge(&mut attributes)? {
            validate_eap_challenge(&attributes)?;
        }
        encode_radius_v11_packet(&RadiusV11Packet {
            code,
            token,
            attributes: attributes
                .iter()
                .map(|(kind, value)| RadiusAttribute { kind: *kind, value })
                .collect(),
        })
    })();
    // RADIUS/1.1 Vendor-Specific Attributes can carry raw MPPE keys.
    for (kind, value) in &mut attributes {
        if *kind == attrs::VENDOR_SPECIFIC {
            value.zeroize();
        }
    }
    encoded
}

fn prepare_access_challenge(attributes: &mut Vec<(u8, Vec<u8>)>) -> QidResult<bool> {
    validate_access_challenge_state(attributes)?;
    if attributes.is_empty() {
        return Err(QidError::BadRequest {
            message: "Access-Challenge requires at least one attribute".to_string(),
        });
    }
    let has_eap = attributes
        .iter()
        .any(|(kind, _)| *kind == attrs::EAP_MESSAGE);
    if has_eap {
        attributes.retain(|(kind, _)| *kind != attrs::REPLY_MESSAGE);
    }
    Ok(has_eap)
}

/// Encode and sign a RADIUS response.
///
/// Access-Accept/Reject/Challenge responses always contain exactly one
/// first-position Message-Authenticator, inserted if absent and normalized
/// there if supplied. Its HMAC-MD5 uses the original Request Authenticator in
/// the packet header and a zeroed attribute value, before the MD5 Response
/// Authenticator. Other permitted responses retain a caller-supplied
/// Message-Authenticator at its supplied position. Duplicates or wrong
/// lengths are rejected, and Message-Authenticator is forbidden on
/// Accounting-Response (RFC 2869 table).
pub fn encode_radius_response(
    identifier: u8,
    request_authenticator: &[u8; 16],
    code: RadiusCode,
    mut attributes: Vec<(u8, Vec<u8>)>,
    shared_secret: &[u8],
) -> QidResult<Vec<u8>> {
    let has_eap = if code == RadiusCode::AccessChallenge {
        prepare_access_challenge(&mut attributes)?
    } else {
        attributes
            .iter()
            .any(|(kind, _)| *kind == attrs::EAP_MESSAGE)
    };
    let mut message_authenticator_index: Option<usize> = None;
    for (index, (kind, value)) in attributes.iter().enumerate() {
        if *kind == attrs::MESSAGE_AUTHENTICATOR {
            if value.len() != 16 {
                return Err(QidError::BadRequest {
                    message: "invalid RADIUS Message-Authenticator length".to_string(),
                });
            }
            if message_authenticator_index.is_some() {
                return Err(QidError::BadRequest {
                    message: "duplicate RADIUS Message-Authenticator".to_string(),
                });
            }
            message_authenticator_index = Some(index);
        }
    }
    if code == RadiusCode::AccountingResponse && message_authenticator_index.is_some() {
        return Err(QidError::BadRequest {
            message: "Message-Authenticator is not permitted in Accounting-Response".to_string(),
        });
    }
    let is_access = matches!(
        code,
        RadiusCode::AccessAccept | RadiusCode::AccessReject | RadiusCode::AccessChallenge
    );
    let is_coa_response = matches!(
        code,
        RadiusCode::CoAACK
            | RadiusCode::CoANAK
            | RadiusCode::DisconnectACK
            | RadiusCode::DisconnectNAK
    );
    if message_authenticator_index.is_some() && !(is_access || is_coa_response) {
        return Err(QidError::BadRequest {
            message: "Message-Authenticator is not permitted here".to_string(),
        });
    }
    if has_eap && !is_access {
        return Err(QidError::BadRequest {
            message: "EAP-Message is only permitted in Access responses".to_string(),
        });
    }
    if is_access {
        let authenticator = message_authenticator_index
            .map(|index| attributes.remove(index))
            .unwrap_or_else(|| (attrs::MESSAGE_AUTHENTICATOR, vec![0; 16]));
        attributes.insert(0, authenticator);
        message_authenticator_index = Some(0);
    }
    if let Some(index) = message_authenticator_index {
        attributes[index].1 = vec![0; 16];
    }
    let length = RADIUS_HEADER_LEN
        + attributes
            .iter()
            .map(|(_, value)| value.len() + 2)
            .sum::<usize>();
    if length > RADIUS_MAX_PACKET_LEN
        || attributes
            .iter()
            .any(|(_, value)| value.len() > RADIUS_MAX_ATTRIBUTE_VALUE_LEN)
    {
        return Err(QidError::BadRequest {
            message: "RADIUS response packet or attribute is too long".to_string(),
        });
    }
    if code == RadiusCode::AccessChallenge && has_eap {
        validate_eap_challenge(&attributes)?;
    }
    let mut buf = encode_radius_packet(&RadiusPacket {
        code,
        identifier,
        authenticator: *request_authenticator,
        attributes: attributes
            .iter()
            .map(|(kind, value)| RadiusAttribute { kind: *kind, value })
            .collect(),
    });
    if let Some(index) = message_authenticator_index {
        let mut offset = RADIUS_HEADER_LEN;
        for (current, (_, value)) in attributes.iter().enumerate() {
            if current == index {
                offset += 2;
                break;
            }
            offset += value.len() + 2;
        }
        let mac = radius_message_authenticator(shared_secret, &buf, request_authenticator, offset)?;
        buf[offset..offset + 16].copy_from_slice(&mac);
    }
    let authenticator = radius_authenticator(shared_secret, &buf, request_authenticator);
    buf[4..RADIUS_HEADER_LEN].copy_from_slice(&authenticator);
    Ok(buf)
}

// Called only after checking for Accounting-Request, CoA-Request or Disconnect-Request.
fn verify_signed_request(secret: &[u8], wire: &[u8], request: &RadiusPacket<'_>) -> QidResult<()> {
    let expected = radius_authenticator(secret, wire, &[0; 16]);
    if !constant_time_eq(expected, request.authenticator) {
        return Err(QidError::Unauthorized {
            message: "RADIUS request authenticator mismatch".to_string(),
        });
    }
    Ok(())
}

fn verify_request_message_authenticator(
    secret: &[u8],
    wire: &[u8],
    request: &RadiusPacket<'_>,
    header_authenticator: &[u8; 16],
    required: bool,
) -> QidResult<()> {
    let mut offset = RADIUS_HEADER_LEN + 2;
    let mut message_authenticator = None;
    for attr in &request.attributes {
        if attr.kind == attrs::MESSAGE_AUTHENTICATOR {
            if attr.value.len() != 16 || message_authenticator.is_some() {
                return Err(QidError::BadRequest {
                    message: "invalid or duplicate RADIUS Message-Authenticator".to_string(),
                });
            }
            message_authenticator = Some((offset, attr.value));
        }
        offset += attr.value.len() + 2;
    }
    if let Some((offset, value)) = message_authenticator {
        let expected = radius_message_authenticator(secret, wire, header_authenticator, offset)?;
        if !constant_time_eq(expected, value) {
            return Err(QidError::Unauthorized {
                message: "RADIUS Message-Authenticator mismatch".to_string(),
            });
        }
    } else if required {
        return Err(QidError::Unauthorized {
            message: "RADIUS Access-Request requires Message-Authenticator".to_string(),
        });
    }
    Ok(())
}

pub use crate::attrs;

/// Start a RADIUS authentication UDP server. The server runs until
/// the supplied `shutdown` future resolves.
pub async fn run_radius_server(
    bind_addr: std::net::SocketAddr,
    shared_secret: Vec<u8>,
    shutdown: tokio::sync::oneshot::Receiver<()>,
) -> QidResult<()> {
    let socket = tokio::net::UdpSocket::bind(bind_addr)
        .await
        .map_err(|e| QidError::Internal {
            message: format!("RADIUS bind failed: {e}"),
        })?;
    run_radius_server_with_socket(
        socket,
        shared_secret,
        Arc::new(|_, _, _| Box::pin(unconfigured_access_decision())),
        shutdown,
    )
    .await
}

pub async fn run_radius_server_with_socket(
    socket: tokio::net::UdpSocket,
    shared_secret: Vec<u8>,
    authorizer: RadiusAccessAuthorizer,
    shutdown: tokio::sync::oneshot::Receiver<()>,
) -> QidResult<()> {
    run_radius_server_with_socket_and_cache_config(
        socket,
        shared_secret,
        authorizer,
        RadiusUdpDuplicateCacheConfig::default(),
        shutdown,
    )
    .await
}

/// Serve one realm's UDP RADIUS authentication with its configured response cache.
pub async fn run_radius_server_with_socket_and_cache_config(
    socket: tokio::net::UdpSocket,
    shared_secret: Vec<u8>,
    authorizer: RadiusAccessAuthorizer,
    cache_config: RadiusUdpDuplicateCacheConfig,
    shutdown: tokio::sync::oneshot::Receiver<()>,
) -> QidResult<()> {
    let cache = Arc::new(RadiusUdpDuplicateCache::new(cache_config)?);
    serve_udp(
        socket,
        DATAGRAM_BUFFER_LEN,
        shutdown,
        |socket, peer, packet| {
            let secret = shared_secret.clone();
            let authorizer = authorizer.clone();
            let cache = cache.clone();
            async move {
                if packet.len() == DATAGRAM_BUFFER_LEN {
                    return;
                }
                let key = DuplicateRequestKey::new(peer, &packet);
                if let Ok(response) = cache
                    .get_or_insert_with(
                        key,
                        handle_radius_access_request_bytes_with_authorizer(
                            &packet,
                            &secret,
                            RadiusAccessRequestContext::Udp(peer),
                            authorizer.as_ref(),
                        ),
                    )
                    .await
                {
                    let _ = socket.send_to(&response, peer).await;
                }
            }
        },
    )
    .await;
    Ok(())
}

async fn serve_udp<Fut>(
    socket: tokio::net::UdpSocket,
    buffer_len: usize,
    mut shutdown: oneshot::Receiver<()>,
    handle: impl Fn(Arc<tokio::net::UdpSocket>, SocketAddr, Vec<u8>) -> Fut,
) where
    Fut: Future<Output = ()> + Send + 'static,
{
    let socket = Arc::new(socket);
    let mut buffer = vec![0; buffer_len];
    let mut handlers = tokio::task::JoinSet::new();
    loop {
        tokio::select! {
            biased;
            _ = &mut shutdown => break,
            _ = handlers.join_next(), if !handlers.is_empty() => {},
            received = socket.recv_from(&mut buffer) => {
                if let Ok((size, peer)) = received {
                    handlers.spawn(handle(socket.clone(), peer, buffer[..size].to_vec()));
                }
            }
        }
    }
    while handlers.join_next().await.is_some() {}
}

/// Start a RADIUS accounting UDP server.  Accepts Accounting-Request
/// packets and responds with Accounting-Response after authenticator
/// validation.
pub async fn run_radius_accounting_server(
    bind_addr: std::net::SocketAddr,
    shared_secret: Vec<u8>,
    sink: Arc<dyn AccountingLineSink>,
    shutdown: tokio::sync::oneshot::Receiver<()>,
) -> QidResult<()> {
    let socket = tokio::net::UdpSocket::bind(bind_addr)
        .await
        .map_err(|e| QidError::Internal {
            message: format!("RADIUS accounting bind failed: {e}"),
        })?;
    run_radius_accounting_server_with_socket(socket, shared_secret, sink, shutdown).await
}

pub async fn run_radius_accounting_server_with_socket(
    socket: tokio::net::UdpSocket,
    shared_secret: Vec<u8>,
    sink: Arc<dyn AccountingLineSink>,
    shutdown: tokio::sync::oneshot::Receiver<()>,
) -> QidResult<()> {
    serve_udp(
        socket,
        RADIUS_MAX_PACKET_LEN,
        shutdown,
        |socket, peer, packet| {
            let secret = shared_secret.clone();
            let sink = sink.clone();
            async move {
                let _ =
                    handle_radius_accounting_request(&socket, peer, packet, &secret, sink).await;
            }
        },
    )
    .await;
    Ok(())
}

/// Start the opt-in RADIUS CoA / Disconnect UDP listener (RFC 5176).
/// Authenticated requests receive NAK with Error-Cause 406 because qid does
/// not apply NAS session changes; this listener is not dynamic authorization.
pub async fn run_radius_coa_server(
    bind_addr: std::net::SocketAddr,
    shared_secret: Vec<u8>,
    shutdown: tokio::sync::oneshot::Receiver<()>,
) -> QidResult<()> {
    let socket = tokio::net::UdpSocket::bind(bind_addr)
        .await
        .map_err(|e| QidError::Internal {
            message: format!("RADIUS CoA bind failed: {e}"),
        })?;
    run_radius_coa_server_with_socket(socket, shared_secret, shutdown).await
}

pub async fn run_radius_coa_server_with_socket(
    socket: tokio::net::UdpSocket,
    shared_secret: Vec<u8>,
    shutdown: tokio::sync::oneshot::Receiver<()>,
) -> QidResult<()> {
    serve_udp(
        socket,
        RADIUS_MAX_PACKET_LEN,
        shutdown,
        |socket, peer, packet| {
            let secret = shared_secret.clone();
            async move {
                let _ = handle_radius_coa_request(&socket, peer, packet, &secret).await;
            }
        },
    )
    .await;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    struct CapturingSink {
        records: Arc<std::sync::Mutex<Vec<String>>>,
    }

    impl CapturingSink {
        fn new() -> Self {
            Self {
                records: Arc::default(),
            }
        }
    }

    impl AccountingLineSink for CapturingSink {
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

    struct FailingSink;

    impl AccountingLineSink for FailingSink {
        fn record(
            &self,
            _: String,
        ) -> std::pin::Pin<Box<dyn Future<Output = qid_core::QidResult<()>> + Send + '_>> {
            Box::pin(std::future::ready(Err(qid_core::QidError::Internal {
                message: "test sink failure".into(),
            })))
        }
    }

    struct VecWriter {
        shared: std::sync::Arc<Mutex<Vec<u8>>>,
    }

    impl std::io::Write for VecWriter {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            match self.shared.lock() {
                Ok(mut shared) => shared.extend_from_slice(buf),
                Err(_) => return Err(std::io::Error::other("test writer lock poisoned")),
            }
            Ok(buf.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    struct FailingWriter;

    impl std::io::Write for FailingWriter {
        fn write(&mut self, _buf: &[u8]) -> std::io::Result<usize> {
            Err(std::io::Error::other("test write failure"))
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Err(std::io::Error::other("test flush failure"))
        }
    }

    #[tokio::test]
    async fn radius_v11_access_ignores_message_authenticators_before_policy() -> QidResult<()> {
        use crate::radius_v11::parse_radius_v11_packet;

        let context = RadiusAccessRequestContext::Tls {
            peer_fingerprint: [0xaf; 32],
        };
        let token = [0x69, 0, 0xff, 0x80];
        let user_name = RadiusAttribute {
            kind: attrs::USER_NAME,
            value: b"alice",
        };
        for attributes in [
            vec![user_name.clone()],
            vec![
                RadiusAttribute {
                    kind: attrs::MESSAGE_AUTHENTICATOR,
                    value: &[0x42; 16],
                },
                user_name,
                RadiusAttribute {
                    kind: attrs::MESSAGE_AUTHENTICATOR,
                    value: b"wrong size",
                },
            ],
        ] {
            let request = RadiusV11Packet {
                code: RadiusCode::AccessRequest,
                token,
                attributes,
            };
            let response = handle_radius_v11_access_request_with_authorizer(
                request,
                context,
                &|peer, subject, request| {
                    assert_eq!(peer, context);
                    assert_eq!(subject, "alice");
                    assert!(matches!(request, RadiusAccessRequest::V11(_)));
                    assert_eq!(request.attributes().len(), 1);
                    assert_eq!(request.attributes()[0].kind, attrs::USER_NAME);
                    Box::pin(std::future::ready(RadiusAccessDecision::Accept {
                        reply_message: "ok".into(),
                        session_timeout_seconds: None,
                    }))
                },
            )
            .await?;
            let response = parse_radius_v11_packet(&response)?;
            assert_eq!(response.code, RadiusCode::AccessAccept);
            assert_eq!(response.token, token);
            assert_eq!(response.attributes.len(), 1);
            assert_eq!(response.attributes[0].kind, attrs::REPLY_MESSAGE);
        }
        Ok(())
    }

    #[tokio::test]
    async fn access_responses_echo_proxy_state_in_order_for_every_outcome() -> QidResult<()> {
        use crate::radius_v11::{RadiusV11Packet, parse_radius_v11_packet};

        let challenge = [1, 10, 0, 6, 13, 0x20];
        let cases = [
            (
                RadiusCode::AccessAccept,
                RadiusAccessDecision::Accept {
                    reply_message: "accepted".into(),
                    session_timeout_seconds: None,
                },
            ),
            (
                RadiusCode::AccessReject,
                RadiusAccessDecision::Reject {
                    reply_message: "rejected".into(),
                },
            ),
            (
                RadiusCode::AccessChallenge,
                RadiusAccessDecision::Challenge {
                    attributes: vec![
                        (attrs::EAP_MESSAGE, challenge[..2].to_vec()),
                        (attrs::EAP_MESSAGE, challenge[2..].to_vec()),
                        (attrs::STATE, b"opaque state".to_vec()),
                        (attrs::PROXY_STATE, b"policy value".to_vec()),
                    ],
                },
            ),
        ];
        let request_attributes = || {
            vec![
                RadiusAttribute {
                    kind: attrs::PROXY_STATE,
                    value: b"first proxy",
                },
                RadiusAttribute {
                    kind: attrs::USER_NAME,
                    value: b"alice",
                },
                RadiusAttribute {
                    kind: attrs::EAP_MESSAGE,
                    value: EAP_RESPONSE,
                },
                RadiusAttribute {
                    kind: attrs::PROXY_STATE,
                    value: b"second proxy",
                },
            ]
        };
        let tls_context = RadiusAccessRequestContext::Tls {
            peer_fingerprint: [0x65; 32],
        };
        let token = [0x01, 0x23, 0x45, 0x67];

        for (expected_code, decision) in cases {
            let request = signed_access_request_with_attributes(request_attributes())?;
            let answer = handle_radius_access_request_bytes_with_authorizer(
                &request,
                TEST_SECRET,
                TEST_CONTEXT,
                &|_, _, _| Box::pin(std::future::ready(decision.clone())),
            )
            .await?;
            let (response, wire) = parse_radius_packet_with_wire(&answer)?;
            assert_eq!(response.code, expected_code);
            let proxy_state: Vec<_> = response
                .attributes
                .iter()
                .filter(|attribute| attribute.kind == attrs::PROXY_STATE)
                .map(|attribute| attribute.value)
                .collect();
            assert_eq!(proxy_state, [b"first proxy".as_slice(), b"second proxy"]);
            verify_request_message_authenticator(TEST_SECRET, wire, &response, &[0x42; 16], true)?;
            assert_eq!(
                response.authenticator,
                radius_authenticator(TEST_SECRET, wire, &[0x42; 16])
            );

            let request = RadiusV11Packet {
                code: RadiusCode::AccessRequest,
                token,
                attributes: request_attributes(),
            };
            let answer = handle_radius_v11_access_request_with_authorizer(
                request,
                tls_context,
                &|_, _, _| Box::pin(std::future::ready(decision.clone())),
            )
            .await?;
            let response = parse_radius_v11_packet(&answer)?;
            assert_eq!(response.code, expected_code);
            assert_eq!(response.token, token);
            let proxy_state: Vec<_> = response
                .attributes
                .iter()
                .filter(|attribute| attribute.kind == attrs::PROXY_STATE)
                .map(|attribute| attribute.value)
                .collect();
            assert_eq!(proxy_state, [b"first proxy".as_slice(), b"second proxy"]);
        }
        Ok(())
    }

    const TEST_CONTEXT: RadiusAccessRequestContext =
        RadiusAccessRequestContext::Udp(SocketAddr::new(
            std::net::IpAddr::V4(std::net::Ipv4Addr::new(192, 0, 2, 1)),
            18120,
        ));
    const TEST_SECRET: &[u8] = b"synthetic-radius-challenge-test";
    const EAP_RESPONSE: &[u8] = &[2, 9, 0, 10, 1, b'a', b'l', b'i', b'c', b'e'];

    fn signed_access_request(eap: Option<&[u8]>) -> QidResult<Vec<u8>> {
        let mut attributes = vec![RadiusAttribute {
            kind: attrs::USER_NAME,
            value: b"alice",
        }];
        if let Some(eap) = eap {
            attributes.push(RadiusAttribute {
                kind: attrs::EAP_MESSAGE,
                value: eap,
            });
        }
        signed_access_request_with_attributes(attributes)
    }

    fn signed_access_request_with_attributes(
        mut attributes: Vec<RadiusAttribute<'_>>,
    ) -> QidResult<Vec<u8>> {
        let authenticator = [0x42; 16];
        attributes.push(RadiusAttribute {
            kind: attrs::MESSAGE_AUTHENTICATOR,
            value: &[0; 16],
        });
        let mut wire = encode_radius_packet(&RadiusPacket {
            code: RadiusCode::AccessRequest,
            identifier: 17,
            authenticator,
            attributes,
        });
        let offset = wire.len() - 16;
        let mac = radius_message_authenticator(TEST_SECRET, &wire, &authenticator, offset)?;
        wire[offset..].copy_from_slice(&mac);
        Ok(wire)
    }

    #[tokio::test]
    async fn eap_access_challenge_round_trips_with_state_and_authenticators() -> QidResult<()> {
        let request = signed_access_request(Some(EAP_RESPONSE))?;
        let eap = [1, 10, 0, 6, 13, 0x20]; // EAP-Request with EAP-TLS Start flag.
        let state = b"opaque state";
        let answer = handle_radius_access_request_bytes_with_authorizer(
            &request,
            TEST_SECRET,
            TEST_CONTEXT,
            &|_, user, _| {
                assert_eq!(user, "alice");
                Box::pin(std::future::ready(RadiusAccessDecision::Challenge {
                    attributes: vec![
                        (attrs::EAP_MESSAGE, eap[..2].to_vec()),
                        (attrs::EAP_MESSAGE, eap[2..].to_vec()),
                        (attrs::STATE, state.to_vec()),
                        (attrs::REPLY_MESSAGE, b"not sent with EAP".to_vec()),
                    ],
                }))
            },
        )
        .await?;
        let (packet, wire) = parse_radius_packet_with_wire(&answer)?;
        assert_eq!(packet.code, RadiusCode::AccessChallenge);
        assert_eq!(packet.identifier, request[1]);
        let kinds: Vec<_> = packet.attributes.iter().map(|attr| attr.kind).collect();
        assert_eq!(
            kinds,
            [
                attrs::MESSAGE_AUTHENTICATOR,
                attrs::EAP_MESSAGE,
                attrs::EAP_MESSAGE,
                attrs::STATE
            ]
        );
        let reassembled = [packet.attributes[1].value, packet.attributes[2].value].concat();
        assert_eq!(reassembled, eap);
        assert_eq!(packet.attributes[3].value, state);

        let request_authenticator = [0x42; 16];
        verify_request_message_authenticator(
            TEST_SECRET,
            wire,
            &packet,
            &request_authenticator,
            true,
        )?;
        assert_eq!(
            packet.authenticator,
            radius_authenticator(TEST_SECRET, wire, &request_authenticator)
        );
        Ok(())
    }

    #[tokio::test]
    async fn eap_access_request_without_username_reaches_authorizer() -> QidResult<()> {
        for attributes in [
            vec![RadiusAttribute {
                kind: attrs::EAP_MESSAGE,
                value: EAP_RESPONSE,
            }],
            vec![
                RadiusAttribute {
                    kind: attrs::USER_NAME,
                    value: &[0xff],
                },
                RadiusAttribute {
                    kind: attrs::EAP_MESSAGE,
                    value: EAP_RESPONSE,
                },
            ],
        ] {
            let request = signed_access_request_with_attributes(attributes)?;
            let answer = handle_radius_access_request_bytes_with_authorizer(
                &request,
                TEST_SECRET,
                TEST_CONTEXT,
                &|_, user, _| {
                    assert!(user.is_empty());
                    Box::pin(std::future::ready(RadiusAccessDecision::Challenge {
                        attributes: vec![(attrs::EAP_MESSAGE, vec![1, 9, 0, 6, 13, 0x20])],
                    }))
                },
            )
            .await?;
            let response = crate::parse_radius_packet(&answer)?;
            assert_eq!(response.code, RadiusCode::AccessChallenge);
            assert_eq!(response.attributes[0].kind, attrs::MESSAGE_AUTHENTICATOR);
            assert_eq!(response.attributes[1].kind, attrs::EAP_MESSAGE);
            assert_eq!(response.attributes[1].value, [1, 9, 0, 6, 13, 0x20]);
        }
        Ok(())
    }

    #[tokio::test]
    async fn incoming_eap_message_attributes_must_be_consecutive() -> QidResult<()> {
        let first = &EAP_RESPONSE[..4];
        let second = &EAP_RESPONSE[4..];
        let consecutive = signed_access_request_with_attributes(vec![
            RadiusAttribute {
                kind: attrs::USER_NAME,
                value: b"alice",
            },
            RadiusAttribute {
                kind: attrs::EAP_MESSAGE,
                value: first,
            },
            RadiusAttribute {
                kind: attrs::EAP_MESSAGE,
                value: second,
            },
        ])?;
        let answer = handle_radius_access_request_bytes_with_authorizer(
            &consecutive,
            TEST_SECRET,
            TEST_CONTEXT,
            &|_, user, _| {
                assert_eq!(user, "alice");
                Box::pin(std::future::ready(RadiusAccessDecision::Reject {
                    reply_message: "not authorized".to_string(),
                }))
            },
        )
        .await?;
        let response = crate::parse_radius_packet(&answer)?;
        assert_eq!(response.code, RadiusCode::AccessReject);
        assert_eq!(response.attributes[0].kind, attrs::MESSAGE_AUTHENTICATOR);
        assert_eq!(response.attributes[1].kind, attrs::EAP_MESSAGE);
        assert_eq!(response.attributes[1].value, [4, 9, 0, 4]);

        let interleaved = signed_access_request_with_attributes(vec![
            RadiusAttribute {
                kind: attrs::EAP_MESSAGE,
                value: first,
            },
            RadiusAttribute {
                kind: attrs::USER_NAME,
                value: b"alice",
            },
            RadiusAttribute {
                kind: attrs::EAP_MESSAGE,
                value: second,
            },
        ])?;
        let result = handle_radius_access_request_bytes_with_authorizer(
            &interleaved,
            TEST_SECRET,
            TEST_CONTEXT,
            &|_, _, _| panic!("interleaved EAP attributes must not reach the authorizer"),
        )
        .await;
        assert!(matches!(result, Err(QidError::BadRequest { .. })));
        Ok(())
    }

    #[test]
    fn all_access_responses_have_first_valid_message_authenticator() -> QidResult<()> {
        let request_authenticator = [0x73; 16];
        for (code, attributes) in [
            (
                RadiusCode::AccessAccept,
                vec![(attrs::REPLY_MESSAGE, b"accepted".to_vec())],
            ),
            (
                RadiusCode::AccessReject,
                vec![
                    (attrs::REPLY_MESSAGE, b"rejected".to_vec()),
                    (attrs::MESSAGE_AUTHENTICATOR, vec![0xa5; 16]),
                ],
            ),
            (
                RadiusCode::AccessChallenge,
                vec![(attrs::STATE, b"opaque state".to_vec())],
            ),
        ] {
            let answer =
                encode_radius_response(31, &request_authenticator, code, attributes, TEST_SECRET)?;
            let (response, wire) = parse_radius_packet_with_wire(&answer)?;
            assert_eq!(response.code, code);
            assert_eq!(
                response.attributes.first().map(|attribute| attribute.kind),
                Some(attrs::MESSAGE_AUTHENTICATOR)
            );
            assert_eq!(
                response
                    .attributes
                    .iter()
                    .filter(|attribute| attribute.kind == attrs::MESSAGE_AUTHENTICATOR)
                    .count(),
                1
            );
            verify_request_message_authenticator(
                TEST_SECRET,
                wire,
                &response,
                &request_authenticator,
                true,
            )?;
            assert_eq!(
                response.authenticator,
                radius_authenticator(TEST_SECRET, wire, &request_authenticator)
            );
        }
        Ok(())
    }

    #[tokio::test]
    async fn non_eap_access_challenge_preserves_reply_message() -> QidResult<()> {
        let request = signed_access_request(None)?;
        let answer = handle_radius_access_request_bytes_with_authorizer(
            &request,
            TEST_SECRET,
            TEST_CONTEXT,
            &|_, _, _| {
                Box::pin(std::future::ready(RadiusAccessDecision::Challenge {
                    attributes: vec![(attrs::REPLY_MESSAGE, b"Enter passcode".to_vec())],
                }))
            },
        )
        .await?;
        let packet = crate::parse_radius_packet(&answer)?;
        assert_eq!(packet.code, RadiusCode::AccessChallenge);
        assert_eq!(packet.attributes.len(), 2);
        assert_eq!(packet.attributes[0].kind, attrs::MESSAGE_AUTHENTICATOR);
        assert_eq!(packet.attributes[1].kind, attrs::REPLY_MESSAGE);
        assert_eq!(packet.attributes[1].value, b"Enter passcode");
        Ok(())
    }

    #[tokio::test]
    async fn malformed_access_challenges_fail_closed() -> QidResult<()> {
        let request = signed_access_request(Some(EAP_RESPONSE))?;
        let eap = |value: &[u8]| (attrs::EAP_MESSAGE, value.to_vec());
        for (case, attributes) in [
            ("missing EAP-Message", vec![(attrs::STATE, vec![1])]),
            ("empty fragment", vec![eap(&[]), eap(&[1, 10, 0, 5, 1])]),
            ("truncated frame", vec![eap(&[1, 10, 0]), eap(&[6, 1])]),
            ("trailing bytes", vec![eap(&[1, 10, 0, 5, 1]), eap(&[0])]),
            ("missing Type", vec![eap(&[1, 10, 0, 4])]),
            ("not an EAP-Request", vec![eap(EAP_RESPONSE)]),
            (
                "empty State",
                vec![eap(&[1, 10, 0, 6, 13, 0x20]), (attrs::STATE, Vec::new())],
            ),
            (
                "duplicate State",
                vec![
                    eap(&[1, 10, 0, 6, 13, 0x20]),
                    (attrs::STATE, vec![1]),
                    (attrs::STATE, vec![2]),
                ],
            ),
            (
                "non-consecutive fragments",
                vec![eap(&[1, 10]), (attrs::STATE, vec![1]), eap(&[0, 5, 1])],
            ),
        ] {
            let result = handle_radius_access_request_bytes_with_authorizer(
                &request,
                TEST_SECRET,
                TEST_CONTEXT,
                &|_, _, _| {
                    Box::pin(std::future::ready(RadiusAccessDecision::Challenge {
                        attributes: attributes.clone(),
                    }))
                },
            )
            .await;
            assert!(matches!(result, Err(QidError::BadRequest { .. })), "{case}");
        }
        let request = signed_access_request(None)?;
        let result = handle_radius_access_request_bytes_with_authorizer(
            &request,
            TEST_SECRET,
            TEST_CONTEXT,
            &|_, _, _| {
                Box::pin(std::future::ready(RadiusAccessDecision::Challenge {
                    attributes: Vec::new(),
                }))
            },
        )
        .await;
        assert!(
            matches!(result, Err(QidError::BadRequest { .. })),
            "no challenge attributes"
        );
        Ok(())
    }

    #[tokio::test]
    async fn empty_username_is_rejected() -> QidResult<()> {
        let (code, attributes) = decide_radius_response("", None, |_| {
            panic!("missing user-name must not reach the authorizer")
        })
        .await?;
        assert_eq!(code, RadiusCode::AccessReject);
        assert_eq!(attributes[0].0, attrs::REPLY_MESSAGE);
        Ok(())
    }

    #[tokio::test]
    async fn eap_request_role_reversal_gets_authenticated_no_preference_nak() -> QidResult<()> {
        let eap_request = [1, 31, 0, 5, 1];
        let request = signed_access_request_with_attributes(vec![RadiusAttribute {
            kind: attrs::EAP_MESSAGE,
            value: &eap_request,
        }])?;
        let answer = handle_radius_access_request_bytes_with_authorizer(
            &request,
            TEST_SECRET,
            TEST_CONTEXT,
            &|_, _, _| panic!("role reversal must not reach the authorizer"),
        )
        .await?;
        let (response, wire) = parse_radius_packet_with_wire(&answer)?;
        assert_eq!(response.code, RadiusCode::AccessReject);
        assert_eq!(response.attributes[0].kind, attrs::MESSAGE_AUTHENTICATOR);
        assert_eq!(response.attributes[1].kind, attrs::EAP_MESSAGE);
        assert_eq!(response.attributes[1].value, [2, 31, 0, 6, 3, 0]);
        verify_request_message_authenticator(TEST_SECRET, wire, &response, &[0x42; 16], true)?;
        assert_eq!(
            response.authenticator,
            radius_authenticator(TEST_SECRET, wire, &[0x42; 16])
        );
        Ok(())
    }

    #[tokio::test]
    async fn eap_outcomes_are_not_valid_access_request_input() -> QidResult<()> {
        for frame in [[3, 31, 0, 4], [4, 31, 0, 4]] {
            let request = signed_access_request_with_attributes(vec![RadiusAttribute {
                kind: attrs::EAP_MESSAGE,
                value: &frame,
            }])?;
            let result = handle_radius_access_request_bytes_with_authorizer(
                &request,
                TEST_SECRET,
                TEST_CONTEXT,
                &|_, _, _| panic!("EAP outcome must not reach the authorizer"),
            )
            .await;
            assert!(matches!(result, Err(QidError::BadRequest { .. })));
        }
        Ok(())
    }

    #[tokio::test]
    async fn named_user_is_rejected_without_authorizer_approval() -> QidResult<()> {
        let (code, attributes) = decide_radius_response("alice", None, |_| {
            Box::pin(std::future::ready(RadiusAccessDecision::Reject {
                reply_message: "not authorized".to_string(),
            }))
        })
        .await?;
        assert_eq!(code, RadiusCode::AccessReject);
        assert!(
            attributes
                .iter()
                .any(|(kind, _)| *kind == attrs::REPLY_MESSAGE)
        );
        Ok(())
    }

    #[tokio::test]
    async fn named_user_is_accepted_with_authorizer_approval() -> QidResult<()> {
        let (code, attributes) = decide_radius_response("alice", None, |_| {
            Box::pin(std::future::ready(RadiusAccessDecision::Accept {
                reply_message: "accepted".to_string(),
                session_timeout_seconds: Some(3600),
            }))
        })
        .await?;
        assert_eq!(code, RadiusCode::AccessAccept);
        assert!(
            attributes
                .iter()
                .any(|(kind, _)| *kind == attrs::SESSION_TIMEOUT)
        );
        Ok(())
    }

    #[tokio::test]
    async fn session_timeout_encodes_as_four_octet_big_endian() -> QidResult<()> {
        let (_, attributes) = decide_radius_response("alice", None, |_| {
            Box::pin(std::future::ready(RadiusAccessDecision::Accept {
                reply_message: "accepted".to_string(),
                session_timeout_seconds: Some(3600),
            }))
        })
        .await?;
        let value = attributes
            .iter()
            .find(|(kind, _)| *kind == attrs::SESSION_TIMEOUT)
            .map(|(_, value)| value.clone())
            .expect("Session-Timeout present");
        // RFC 2865 §5.27: 3600 is 0x00000E10, not ASCII "3600".
        assert_eq!(value, 3600u32.to_be_bytes().to_vec());
        Ok(())
    }

    #[tokio::test]
    async fn unsupported_coa_and_disconnect_nak_with_error_cause_and_context() {
        let server = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let peer = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let peer_addr = peer.local_addr().unwrap();
        let cases = [
            (RadiusCode::CoARequest, RadiusCode::CoANAK, true),
            (
                RadiusCode::DisconnectRequest,
                RadiusCode::DisconnectNAK,
                false,
            ),
        ];

        for (request_code, response_code, include_state) in cases {
            for include_message_authenticator in [false, true] {
                let mut attributes = vec![RadiusAttribute {
                    kind: attrs::PROXY_STATE,
                    value: b"first proxy",
                }];
                if include_state {
                    attributes.push(RadiusAttribute {
                        kind: attrs::STATE,
                        value: b"opaque state",
                    });
                }
                attributes.push(RadiusAttribute {
                    kind: attrs::PROXY_STATE,
                    value: b"second proxy",
                });
                let request =
                    signed_coa_request(request_code, attributes, include_message_authenticator)
                        .unwrap();
                let (request_packet, _) = parse_radius_packet_with_wire(&request).unwrap();
                let request_authenticator = request_packet.authenticator;

                handle_radius_coa_request(&server, peer_addr, request, TEST_SECRET)
                    .await
                    .unwrap();

                let mut response_buffer = [0u8; RADIUS_MAX_PACKET_LEN];
                let (response_len, _) = tokio::time::timeout(
                    std::time::Duration::from_secs(1),
                    peer.recv_from(&mut response_buffer),
                )
                .await
                .expect("CoA NAK response should arrive within one second")
                .unwrap();
                let (response, response_wire) =
                    parse_radius_packet_with_wire(&response_buffer[..response_len]).unwrap();
                assert_eq!(response.code, response_code);
                assert_eq!(response.identifier, 7);
                assert_eq!(
                    response.authenticator,
                    radius_authenticator(TEST_SECRET, response_wire, &request_authenticator)
                );
                assert_eq!(
                    response
                        .attributes
                        .iter()
                        .filter(|attribute| attribute.kind == attrs::ERROR_CAUSE)
                        .map(|attribute| attribute.value)
                        .collect::<Vec<_>>(),
                    [406u32.to_be_bytes().as_slice()]
                );
                assert_eq!(
                    response
                        .attributes
                        .iter()
                        .filter(|attribute| {
                            attribute.kind == attrs::PROXY_STATE
                                || (include_state && attribute.kind == attrs::STATE)
                        })
                        .map(|attribute| (attribute.kind, attribute.value))
                        .collect::<Vec<_>>(),
                    if include_state {
                        vec![
                            (attrs::PROXY_STATE, b"first proxy".as_slice()),
                            (attrs::STATE, b"opaque state".as_slice()),
                            (attrs::PROXY_STATE, b"second proxy".as_slice()),
                        ]
                    } else {
                        vec![
                            (attrs::PROXY_STATE, b"first proxy".as_slice()),
                            (attrs::PROXY_STATE, b"second proxy".as_slice()),
                        ]
                    }
                );
            }
        }

        for corrupt_message_authenticator in [false, true] {
            let mut invalid = signed_coa_request(
                RadiusCode::CoARequest,
                vec![RadiusAttribute {
                    kind: attrs::PROXY_STATE,
                    value: b"proxy",
                }],
                true,
            )
            .unwrap();
            if corrupt_message_authenticator {
                let authenticator_offset = invalid.len() - 16;
                invalid[authenticator_offset] ^= 1;
            } else {
                invalid[4] ^= 1;
            }
            assert!(
                handle_radius_coa_request(&server, peer_addr, invalid, TEST_SECRET)
                    .await
                    .is_err()
            );
            let mut response_buffer = [0u8; RADIUS_MAX_PACKET_LEN];
            assert!(peer.try_recv(&mut response_buffer).is_err());
        }
    }

    #[tokio::test]
    async fn udp_shutdown_drains_authorization_and_accounting() {
        use tokio::{net::UdpSocket, sync::Notify};

        #[derive(Default)]
        struct Gate {
            entered: Notify,
            release: Notify,
        }
        impl AccountingLineSink for Gate {
            fn record(
                &self,
                _: String,
            ) -> Pin<Box<dyn Future<Output = QidResult<()>> + Send + '_>> {
                Box::pin(async {
                    self.entered.notify_one();
                    self.release.notified().await;
                    Ok(())
                })
            }
        }

        for (request, expected) in [
            (
                signed_access_request(None).unwrap(),
                RadiusCode::AccessReject,
            ),
            (
                signed_accounting_request(7, vec![]).unwrap(),
                RadiusCode::AccountingResponse,
            ),
        ] {
            let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            client.connect(socket.local_addr().unwrap()).await.unwrap();
            let gate = Arc::new(Gate::default());
            let handler = gate.clone();
            let (stop, shutdown) = oneshot::channel();
            let listener = async move {
                if expected == RadiusCode::AccountingResponse {
                    run_radius_accounting_server_with_socket(
                        socket,
                        TEST_SECRET.to_vec(),
                        handler,
                        shutdown,
                    )
                    .await
                } else {
                    let authorize: RadiusAccessAuthorizer = Arc::new(move |_, _, _| {
                        let gate = handler.clone();
                        Box::pin(async move {
                            gate.entered.notify_one();
                            gate.release.notified().await;
                            unconfigured_access_decision().await
                        })
                    });
                    run_radius_server_with_socket(socket, TEST_SECRET.to_vec(), authorize, shutdown)
                        .await
                }
            };
            tokio::pin!(listener);
            client.send(&request).await.unwrap();
            tokio::time::timeout(Duration::from_secs(2), async {
                tokio::select! {
                    _ = &mut listener => panic!("listener exited early"),
                    _ = gate.entered.notified() => {}
                }
                stop.send(()).unwrap();
                // Poll shutdown before releasing the handler, without a timing race.
                tokio::select! {
                    biased;
                    _ = &mut listener => panic!("listener detached its handler"),
                    _ = std::future::ready(()) => {}
                }
                gate.release.notify_one();
                listener.await.unwrap();
                let mut response = [0; RADIUS_MAX_PACKET_LEN];
                let n = client.recv(&mut response).await.unwrap();
                assert_eq!(
                    parse_radius_packet_with_wire(&response[..n])
                        .unwrap()
                        .0
                        .code,
                    expected
                );
            })
            .await
            .unwrap();
        }
    }

    #[tokio::test]
    async fn accounting_response_builder_round_trips_with_request_authenticator() -> QidResult<()> {
        let request = signed_accounting_request(
            7,
            vec![RadiusAttribute {
                kind: attrs::USER_NAME,
                value: b"alice",
            }],
        )?;
        let (request_packet, _) = parse_radius_packet_with_wire(&request)?;
        let request_authenticator = request_packet.authenticator;
        let sink = CapturingSink::new();
        let answer = build_radius_accounting_response(&request, TEST_SECRET, &sink).await?;
        let (response, wire) = parse_radius_packet_with_wire(&answer)?;
        assert_eq!(response.code, RadiusCode::AccountingResponse);
        assert_eq!(response.identifier, 7);
        assert!(response.attributes.is_empty());
        assert_eq!(
            response.authenticator,
            radius_authenticator(TEST_SECRET, wire, &request_authenticator)
        );
        Ok(())
    }

    #[tokio::test]
    async fn accounting_response_builder_copies_proxy_state_in_order() {
        // Two Proxy-State attributes with distinct values (plus an
        // unrelated attribute between them): the response must carry
        // exactly the two Proxy-State values, in request order, and its
        // authenticator must verify with the shared secret.
        let request = signed_accounting_request(
            9,
            vec![
                RadiusAttribute {
                    kind: attrs::PROXY_STATE,
                    value: b"first-proxy-state",
                },
                RadiusAttribute {
                    kind: 40, // Acct-Status-Type
                    value: &[1, 0, 0, 0],
                },
                RadiusAttribute {
                    kind: attrs::PROXY_STATE,
                    value: b"second!",
                },
            ],
        )
        .unwrap();
        let (request_packet, _) = parse_radius_packet_with_wire(&request).unwrap();
        let request_authenticator = request_packet.authenticator;
        let sink = CapturingSink::new();
        let response = build_radius_accounting_response(&request, TEST_SECRET, &sink)
            .await
            .unwrap();
        let (parsed, wire) = parse_radius_packet_with_wire(&response).unwrap();
        assert_eq!(parsed.code, RadiusCode::AccountingResponse);
        assert_eq!(parsed.identifier, 9);
        let proxy_values: Vec<&[u8]> = parsed
            .attributes
            .iter()
            .filter(|attr| attr.kind == attrs::PROXY_STATE)
            .map(|attr| attr.value)
            .collect();
        assert_eq!(
            proxy_values,
            vec![b"first-proxy-state".as_slice(), b"second!".as_slice()],
            "Proxy-State attributes copied unmodified and in order"
        );
        assert_eq!(
            parsed.authenticator,
            radius_authenticator(TEST_SECRET, wire, &request_authenticator),
            "response authenticator verifies with the shared secret"
        );
    }

    #[tokio::test]
    async fn accounting_response_builder_rejects_invalid_requests() -> QidResult<()> {
        let request = signed_accounting_request(
            7,
            vec![RadiusAttribute {
                kind: attrs::USER_NAME,
                value: b"alice",
            }],
        )?;
        let sink = CapturingSink::new();
        let error = build_radius_accounting_response(&request, b"wrong secret", &sink)
            .await
            .unwrap_err();
        assert!(
            matches!(&error, QidError::Unauthorized { message }
                if message == "RADIUS request authenticator mismatch"),
            "unexpected error: {error:?}"
        );
        let mut with_mac = signed_accounting_request(
            7,
            vec![
                RadiusAttribute {
                    kind: attrs::USER_NAME,
                    value: b"alice",
                },
                RadiusAttribute {
                    kind: attrs::MESSAGE_AUTHENTICATOR,
                    value: &[0; 16],
                },
            ],
        )?;
        // Re-sign over the Message-Authenticator bytes; the builder rejects
        // its presence before the MD5 check.
        let authenticator = radius_authenticator(TEST_SECRET, &with_mac, &[0; 16]);
        with_mac[4..20].copy_from_slice(&authenticator);
        let error = build_radius_accounting_response(&with_mac, TEST_SECRET, &sink)
            .await
            .unwrap_err();
        assert!(
            matches!(&error, QidError::BadRequest { message }
                if message == "Message-Authenticator is not permitted in Accounting-Request"),
            "unexpected error: {error:?}"
        );
        let access = signed_access_request(None)?;
        let error = build_radius_accounting_response(&access, TEST_SECRET, &sink)
            .await
            .unwrap_err();
        assert!(
            matches!(&error, QidError::BadRequest { message }
                if message == "not an Accounting-Request packet"),
            "unexpected error: {error:?}"
        );
        Ok(())
    }

    #[test]
    fn coa_response_builder_preserves_proxy_state_and_state_in_order() -> QidResult<()> {
        let request = signed_coa_request(
            RadiusCode::CoARequest,
            vec![
                RadiusAttribute {
                    kind: attrs::PROXY_STATE,
                    value: b"first-proxy",
                },
                RadiusAttribute {
                    kind: attrs::USER_NAME,
                    value: b"alice",
                },
                RadiusAttribute {
                    kind: attrs::STATE,
                    value: b"opaque state",
                },
                RadiusAttribute {
                    kind: attrs::PROXY_STATE,
                    value: b"second-proxy",
                },
            ],
            false,
        )?;
        let (request_packet, _) = parse_radius_packet_with_wire(&request)?;
        let request_authenticator = request_packet.authenticator;
        let answer = build_radius_coa_response(&request, TEST_SECRET)?;
        let (response, wire) = parse_radius_packet_with_wire(&answer)?;
        assert_eq!(response.code, RadiusCode::CoANAK);
        assert_eq!(response.identifier, 7);
        let kinds: Vec<u8> = response.attributes.iter().map(|attr| attr.kind).collect();
        assert_eq!(
            kinds,
            vec![
                attrs::PROXY_STATE,
                attrs::STATE,
                attrs::PROXY_STATE,
                attrs::ERROR_CAUSE
            ]
        );
        assert_eq!(response.attributes[0].value, b"first-proxy");
        assert_eq!(response.attributes[1].value, b"opaque state");
        assert_eq!(response.attributes[2].value, b"second-proxy");
        assert_eq!(response.attributes[3].value, 406u32.to_be_bytes());
        assert!(
            response
                .attributes
                .iter()
                .all(|attr| attr.kind != attrs::USER_NAME),
            "User-Name must not be echoed"
        );
        assert_eq!(
            response.authenticator,
            radius_authenticator(TEST_SECRET, wire, &request_authenticator)
        );
        Ok(())
    }

    #[test]
    fn disconnect_response_builder_drops_state() -> QidResult<()> {
        let request = signed_coa_request(
            RadiusCode::DisconnectRequest,
            vec![
                RadiusAttribute {
                    kind: attrs::PROXY_STATE,
                    value: b"proxy",
                },
                RadiusAttribute {
                    kind: attrs::STATE,
                    value: b"opaque state",
                },
                RadiusAttribute {
                    kind: attrs::USER_NAME,
                    value: b"alice",
                },
            ],
            true,
        )?;
        let (request_packet, _) = parse_radius_packet_with_wire(&request)?;
        let request_authenticator = request_packet.authenticator;
        let answer = build_radius_coa_response(&request, TEST_SECRET)?;
        let (response, wire) = parse_radius_packet_with_wire(&answer)?;
        assert_eq!(response.code, RadiusCode::DisconnectNAK);
        let kinds: Vec<u8> = response.attributes.iter().map(|attr| attr.kind).collect();
        assert_eq!(kinds, vec![attrs::PROXY_STATE, attrs::ERROR_CAUSE]);
        assert_eq!(response.attributes[0].value, b"proxy");
        assert_eq!(response.attributes[1].value, 406u32.to_be_bytes());
        assert_eq!(
            response.authenticator,
            radius_authenticator(TEST_SECRET, wire, &request_authenticator)
        );
        Ok(())
    }

    #[test]
    fn coa_response_builder_rejects_invalid_requests() -> QidResult<()> {
        let request = signed_coa_request(
            RadiusCode::CoARequest,
            vec![RadiusAttribute {
                kind: attrs::USER_NAME,
                value: b"alice",
            }],
            false,
        )?;
        let mut tampered = request.clone();
        tampered[4] ^= 1;
        assert!(build_radius_coa_response(&tampered, TEST_SECRET).is_err());
        let error = build_radius_coa_response(&request, b"wrong secret").unwrap_err();
        assert!(
            matches!(&error, QidError::Unauthorized { .. }),
            "unexpected error: {error:?}"
        );
        let access = signed_access_request(None)?;
        let error = build_radius_coa_response(&access, TEST_SECRET).unwrap_err();
        assert!(
            matches!(&error, QidError::BadRequest { message }
                if message == "not a CoA/Disconnect-Request packet"),
            "unexpected error: {error:?}"
        );
        Ok(())
    }

    #[test]
    fn radius_accounting_record_extracts_fields() {
        use crate::radius_attrs;
        let attributes = vec![
            RadiusAttribute {
                kind: attrs::USER_NAME,
                value: b"alice",
            },
            RadiusAttribute {
                kind: radius_attrs::ACCT_STATUS_TYPE,
                value: &[0, 0, 0, 2],
            },
            RadiusAttribute {
                kind: radius_attrs::ACCT_SESSION_ID,
                value: b"sess-123",
            },
            RadiusAttribute {
                kind: attrs::PROXY_STATE,
                value: b"first-proxy",
            },
            RadiusAttribute {
                kind: attrs::PROXY_STATE,
                value: b"second-proxy",
            },
            RadiusAttribute {
                kind: attrs::REPLY_MESSAGE,
                value: b"unrelated",
            },
            RadiusAttribute {
                kind: 46,
                value: &[0, 0, 0, 90],
            },
            RadiusAttribute {
                kind: radius_attrs::ACCT_INPUT_OCTETS,
                value: &[0, 0, 16, 0],
            },
        ];
        let record = radius_accounting_record(&attributes);
        assert_eq!(record.user_name.as_deref(), Some("alice"));
        assert_eq!(record.acct_status_type, Some(2));
        assert_eq!(record.acct_session_id.as_deref(), Some("sess-123"));
        assert_eq!(record.proxy_state_count, 2);
        assert_eq!(record.attribute_count, 8);
        // Every request attribute survives verbatim, in wire order.
        assert_eq!(
            record.attributes,
            vec![
                (attrs::USER_NAME, b"alice".to_vec()),
                (radius_attrs::ACCT_STATUS_TYPE, vec![0, 0, 0, 2]),
                (radius_attrs::ACCT_SESSION_ID, b"sess-123".to_vec()),
                (attrs::PROXY_STATE, b"first-proxy".to_vec()),
                (attrs::PROXY_STATE, b"second-proxy".to_vec()),
                (attrs::REPLY_MESSAGE, b"unrelated".to_vec()),
                (46u8, vec![0, 0, 0, 90]),
                (radius_attrs::ACCT_INPUT_OCTETS, vec![0, 0, 16, 0]),
            ]
        );
        // Two Stop records differing only in usage values stay distinct.
        let mut varied = attributes.clone();
        varied[6] = RadiusAttribute {
            kind: 46,
            value: &[0, 0, 0, 91],
        };
        let varied_record = radius_accounting_record(&varied);
        assert_ne!(record, varied_record);
        // First occurrence wins for singular fields.
        let duplicates = vec![
            RadiusAttribute {
                kind: attrs::USER_NAME,
                value: b"alice",
            },
            RadiusAttribute {
                kind: attrs::USER_NAME,
                value: b"bob",
            },
            RadiusAttribute {
                kind: radius_attrs::ACCT_STATUS_TYPE,
                value: &[0, 0, 0, 2],
            },
            RadiusAttribute {
                kind: radius_attrs::ACCT_STATUS_TYPE,
                value: &[0, 0, 0, 1],
            },
        ];
        let record = radius_accounting_record(&duplicates);
        assert_eq!(record.user_name.as_deref(), Some("alice"));
        assert_eq!(record.acct_status_type, Some(2));
    }

    #[test]
    fn accounting_log_rendering_redacts_opaque_attributes() {
        let record = radius_accounting_record(&[
            RadiusAttribute {
                kind: attrs::USER_NAME,
                value: b"alice",
            },
            RadiusAttribute {
                kind: crate::radius_attrs::ACCT_SESSION_TIME,
                value: &[0, 0, 0, 90],
            },
            RadiusAttribute {
                kind: crate::radius_attrs::ACCT_INPUT_OCTETS,
                value: &[0, 0, 16, 0],
            },
            // Class (25) carrying a bearer-style token, a vendor-specific
            // attribute (26), and Proxy-State (33): opaque bytes must not
            // reach the rendered log form.
            RadiusAttribute {
                kind: 25,
                value: b"secret-token",
            },
            RadiusAttribute {
                kind: 26,
                value: b"vendor-bytes",
            },
            RadiusAttribute {
                kind: attrs::PROXY_STATE,
                value: b"proxysecret",
            },
            // High-order counters (RFC 2869): Input-Octets wraps at 4 GiB;
            // Gigawords carries the high 32 bits and is a plain numeric
            // accounting field, not opaque data.
            RadiusAttribute {
                kind: crate::radius_attrs::ACCT_INPUT_GIGAWORDS,
                value: &[0, 0, 0, 1],
            },
            RadiusAttribute {
                kind: crate::radius_attrs::ACCT_OUTPUT_GIGAWORDS,
                value: &[0, 0, 0, 2],
            },
            // RFC 2868 tagged tunnels: Tunnel-Type tag 1 (L2TP) value 3;
            // Tunnel-Client-Endpoint tag 1 + address text.
            RadiusAttribute {
                kind: crate::radius_attrs::TUNNEL_TYPE,
                value: &[1, 0, 0, 3],
            },
            RadiusAttribute {
                kind: crate::radius_attrs::TUNNEL_CLIENT_ENDPOINT,
                value: b"\x01192.0.0.1",
            },
            RadiusAttribute {
                kind: crate::radius_attrs::TUNNEL_SERVER_ENDPOINT,
                value: b"192.0.0.2",
            },
        ]);
        let rendered = rendered_accounting_attributes(&record);
        let joined = format!("{rendered:?}");
        assert!(
            !joined.contains("secret"),
            "Class bytes must be redacted: {joined}"
        );
        assert!(
            !joined.contains("vendor"),
            "VSA bytes must be redacted: {joined}"
        );
        assert!(
            !joined.contains("proxysecret"),
            "Proxy-State bytes must be redacted: {joined}"
        );
        assert!(
            rendered.contains(&(46, "90".to_string())),
            "session time renders decimal: {rendered:?}"
        );
        assert!(
            rendered.contains(&(42, "4096".to_string())),
            "octet counter renders decimal: {rendered:?}"
        );
        assert!(rendered.contains(&(1, "alice".to_string())));
        assert!(rendered.contains(&(25, "<redacted 12 bytes>".to_string())));
        assert!(rendered.contains(&(33, "<redacted 11 bytes>".to_string())));
        assert!(
            rendered.contains(&(52, "1".to_string())),
            "input gigawords renders decimal, not redacted: {rendered:?}"
        );
        assert!(rendered.contains(&(53, "2".to_string())));
        assert!(
            rendered.contains(&(64, "tag=1:3".to_string())),
            "tagged Tunnel-Type renders tag and 3-byte value: {rendered:?}"
        );
        assert!(
            rendered.contains(&(66, "tag=1:192.0.0.1".to_string())),
            "tagged endpoint renders tag and address: {rendered:?}"
        );
        assert!(rendered.contains(&(67, "192.0.0.2".to_string())));
        // The record itself still retains the verbatim bytes in-process.
        assert_eq!(record.attributes[3].1, b"secret-token");
    }

    #[test]
    fn radius_accounting_record_absent_fields_are_none() {
        use crate::radius_attrs;
        let attributes = vec![RadiusAttribute {
            kind: attrs::REPLY_MESSAGE,
            value: b"unrelated",
        }];
        let record = radius_accounting_record(&attributes);
        assert_eq!(record.user_name, None);
        assert_eq!(record.acct_status_type, None);
        assert_eq!(record.acct_session_id, None);
        assert_eq!(record.proxy_state_count, 0);
        assert_eq!(record.attribute_count, 1);
        // Truncated Acct-Status-Type carries no status value.
        let truncated = vec![RadiusAttribute {
            kind: radius_attrs::ACCT_STATUS_TYPE,
            value: &[0, 2],
        }];
        let record = radius_accounting_record(&truncated);
        assert_eq!(record.acct_status_type, None);
        assert_eq!(record.attribute_count, 1);
    }

    #[tokio::test]
    async fn accounting_sink_huge_capacity_constructs_without_preallocation() {
        // The queue grows only with enqueued jobs, so construction with
        // the largest representable capacity must not allocate for it.
        let sink = StdoutAccountingLineSink::spawned_with(
            std::io::empty(),
            usize::MAX,
            Duration::from_secs(5),
        );
        drop(sink);
    }

    #[tokio::test]
    async fn accounting_sink_receives_record_before_response() -> QidResult<()> {
        let request = signed_accounting_request(
            7,
            vec![
                RadiusAttribute {
                    kind: attrs::USER_NAME,
                    value: b"alice",
                },
                RadiusAttribute {
                    kind: crate::radius_attrs::ACCT_SESSION_ID,
                    value: b"sess-1",
                },
            ],
        )?;
        let sink = CapturingSink::new();
        let answer = build_radius_accounting_response(&request, TEST_SECRET, &sink).await?;
        let records = sink.records.lock().unwrap();
        assert_eq!(records.len(), 1);
        let value: serde_json::Value =
            serde_json::from_str(&records[0]).unwrap_or_else(|e| panic!("invalid JSON: {e}"));
        assert_eq!(value["user_name"], "alice");
        assert_eq!(value["acct_session_id"], "sess-1");
        let (response, _) = parse_radius_packet_with_wire(&answer)?;
        assert_eq!(response.code, RadiusCode::AccountingResponse);
        Ok(())
    }

    #[tokio::test]
    async fn accounting_sink_failure_withholds_response() -> QidResult<()> {
        let request = signed_accounting_request(
            7,
            vec![RadiusAttribute {
                kind: attrs::USER_NAME,
                value: b"alice",
            }],
        )?;
        let sink = FailingSink;
        let error = build_radius_accounting_response(&request, TEST_SECRET, &sink)
            .await
            .unwrap_err();
        assert!(matches!(error, QidError::Internal { .. }));
        Ok(())
    }

    #[tokio::test]
    async fn blocked_writer_times_out_and_rejects_overflow() {
        use std::sync::Condvar;
        struct GatedWriter {
            gate: Arc<(Mutex<bool>, Condvar)>,
            entered: Option<oneshot::Sender<()>>,
        }
        impl Write for GatedWriter {
            fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
                if let Some(entered) = self.entered.take() {
                    let _ = entered.send(());
                }
                let (lock, signal) = &*self.gate;
                let open = lock.lock().unwrap_or_else(|e| e.into_inner());
                // Bound cleanup even if the executor stalls or an assertion fails.
                let (open, _) = signal
                    .wait_timeout_while(open, Duration::from_secs(1), |open| !*open)
                    .unwrap_or_else(|e| e.into_inner());
                if !*open {
                    return Err(std::io::ErrorKind::TimedOut.into());
                }
                Ok(bytes.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let gate = Arc::new((Mutex::new(false), Condvar::new()));
        let (entered, started) = oneshot::channel();
        let writer = GatedWriter {
            gate: gate.clone(),
            entered: Some(entered),
        };
        let sink = Arc::new(StdoutAccountingLineSink::spawned_with(
            writer,
            1,
            Duration::from_millis(100),
        ));
        let first = sink.clone();
        let blocked = tokio::spawn(async move { first.record("A".into()).await });
        assert!(started.await.is_ok());
        let mut queued = sink.record("B".into());
        tokio::select! {
            biased;
            result = &mut queued => panic!("queued record completed early: {result:?}"),
            () = std::future::ready(()) => {}
        }
        let overflow =
            tokio::time::timeout(Duration::from_millis(50), sink.record("C".into())).await;
        assert!(
            matches!(overflow, Ok(Err(QidError::Internal { message })) if message == "accounting sink queue full")
        );
        assert!(
            matches!(blocked.await, Ok(Err(QidError::Internal { message })) if message == "accounting sink timed out")
        );
        assert!(
            matches!(queued.await, Err(QidError::Internal { message }) if message == "accounting sink timed out")
        );
        *gate.0.lock().unwrap_or_else(|e| e.into_inner()) = true;
        gate.1.notify_all();
        drop(sink);
    }

    #[test]
    fn stalled_accounting_writer_does_not_trap_runtime_shutdown() {
        use std::sync::Condvar;
        use std::time::Instant;
        struct StalledWriter {
            gate: Arc<(Mutex<bool>, Condvar)>,
            entered: Option<oneshot::Sender<()>>,
        }
        impl Write for StalledWriter {
            fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
                if let Some(entered) = self.entered.take() {
                    let _ = entered.send(());
                }
                let (lock, signal) = &*self.gate;
                let guard = lock.lock().unwrap_or_else(|e| e.into_inner());
                // Block until the test opens the gate; bounded so a failed
                // test cannot leak this thread forever.
                let (open, _spent) = signal
                    .wait_timeout_while(guard, Duration::from_secs(5), |open| !*open)
                    .unwrap_or_else(|e| e.into_inner());
                if !*open {
                    return Err(std::io::ErrorKind::TimedOut.into());
                }
                Ok(bytes.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let runtime = match tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
        {
            Ok(runtime) => runtime,
            Err(error) => panic!("test runtime build failed: {error}"),
        };
        let gate = Arc::new((Mutex::new(false), Condvar::new()));
        let (entered_tx, entered_rx) = oneshot::channel();
        let writer = StalledWriter {
            gate: gate.clone(),
            entered: Some(entered_tx),
        };
        let sink = Arc::new(StdoutAccountingLineSink::spawned_with(
            writer,
            1,
            Duration::from_millis(100),
        ));
        runtime.block_on(async {
            let task_sink = sink.clone();
            let pending =
                tokio::spawn(async move { task_sink.record("stalled".to_string()).await });
            let entered = tokio::time::timeout(Duration::from_secs(2), entered_rx).await;
            assert!(
                matches!(entered, Ok(Ok(()))),
                "writer thread did not block in write"
            );
            let outcome = pending.await;
            assert!(
                matches!(outcome, Ok(Err(QidError::Internal { ref message })) if message == "accounting sink timed out"),
                "record did not time out while the writer was stalled: {outcome:?}"
            );
        });
        // Dropping the runtime must not wait for the stalled writer thread,
        // which lives outside the runtime. The gate stays closed here.
        let (done_tx, done_rx) = std::sync::mpsc::channel();
        let shutdown_gate = gate.clone();
        std::thread::spawn(move || {
            let started = Instant::now();
            drop(runtime);
            drop(sink);
            drop(shutdown_gate);
            let _ = done_tx.send(started.elapsed());
        });
        let shutdown = done_rx.recv_timeout(Duration::from_secs(2));
        assert!(
            shutdown.is_ok(),
            "runtime shutdown trapped by stalled stdout writer"
        );
        *gate.0.lock().unwrap_or_else(|e| e.into_inner()) = true;
        gate.1.notify_all();
    }

    #[tokio::test]
    async fn stdout_sink_writes_one_flushed_json_line() -> QidResult<()> {
        let record = radius_accounting_record(&[
            RadiusAttribute {
                kind: attrs::USER_NAME,
                value: b"alice",
            },
            RadiusAttribute {
                kind: crate::radius_attrs::ACCT_SESSION_ID,
                value: b"sess-1",
            },
        ]);
        let shared = std::sync::Arc::new(Mutex::new(Vec::<u8>::new()));
        let sink = StdoutAccountingLineSink::spawned(VecWriter {
            shared: shared.clone(),
        });
        sink.record(record.line()).await?;
        let bytes = shared.lock().unwrap().clone();
        assert_eq!(bytes.iter().filter(|b| **b == b'\n').count(), 1);
        assert!(bytes.ends_with(b"\n"));
        let value: serde_json::Value =
            serde_json::from_slice(&bytes[..bytes.len() - 1]).expect("valid JSON line");
        assert_eq!(value["user_name"], serde_json::json!("alice"));
        assert_eq!(value["acct_session_id"], serde_json::json!("sess-1"));
        assert_eq!(value["proxy_state_count"], serde_json::json!(0));
        assert_eq!(value["attribute_count"], serde_json::json!(2));
        assert!(value["attributes"].is_array());
        Ok(())
    }

    #[tokio::test]
    async fn stdout_sink_write_failure_returns_internal() {
        let record = radius_accounting_record(&[RadiusAttribute {
            kind: attrs::USER_NAME,
            value: b"alice",
        }]);
        let sink = StdoutAccountingLineSink::spawned(FailingWriter);
        assert!(matches!(
            sink.record(record.line()).await,
            Err(QidError::Internal { .. })
        ));
    }

    fn signed_accounting_request(
        identifier: u8,
        attributes: Vec<RadiusAttribute<'_>>,
    ) -> QidResult<Vec<u8>> {
        let mut wire = encode_radius_packet(&RadiusPacket {
            code: RadiusCode::AccountingRequest,
            identifier,
            authenticator: [0; 16],
            attributes,
        });
        let authenticator = radius_authenticator(TEST_SECRET, &wire, &[0; 16]);
        wire[4..20].copy_from_slice(&authenticator);
        Ok(wire)
    }

    fn signed_coa_request(
        code: RadiusCode,
        mut attributes: Vec<RadiusAttribute<'_>>,
        include_message_authenticator: bool,
    ) -> QidResult<Vec<u8>> {
        if include_message_authenticator {
            attributes.push(RadiusAttribute {
                kind: attrs::MESSAGE_AUTHENTICATOR,
                value: &[0; 16],
            });
        }
        let mut wire = encode_radius_packet(&RadiusPacket {
            code,
            identifier: 7,
            authenticator: [0; 16],
            attributes,
        });
        if include_message_authenticator {
            let offset = wire.len() - 16;
            let message_authenticator =
                radius_message_authenticator(TEST_SECRET, &wire, &[0; 16], offset)?;
            wire[offset..].copy_from_slice(&message_authenticator);
        }
        let request_authenticator = radius_authenticator(TEST_SECRET, &wire, &[0; 16]);
        wire[4..20].copy_from_slice(&request_authenticator);
        Ok(wire)
    }
}
