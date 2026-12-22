use super::access::*;
use super::encoding::*;
use super::*;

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
pub(super) fn rendered_accounting_attributes(record: &RadiusAccountingRecord) -> Vec<(u8, String)> {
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
pub(super) type AccountingJob = (String, oneshot::Sender<QidResult<()>>);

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

pub(super) struct AccountingJobQueue {
    state: std::sync::Mutex<AccountingJobQueueState>,
    not_empty: std::sync::Condvar,
}

pub(super) struct AccountingJobQueueState {
    jobs: std::collections::VecDeque<AccountingJob>,
    capacity: usize,
    closed: bool,
}

pub(super) enum AccountingEnqueue {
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
