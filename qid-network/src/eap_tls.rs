//! EAP-TLS (Type 13) framing, fragmentation, and authenticated conversations.

use std::io::{self, Write};
use std::sync::Arc;

use qid_core::error::{QidError, QidResult};
use rustls::pki_types::CertificateDer;
use rustls::server::{NoServerSessionStorage, ProducesTickets};
use rustls::{HandshakeKind, NoKeyLog, ProtocolVersion, ServerConfig, ServerConnection};
use zeroize::Zeroizing;

use crate::{EapCode, EapFrame, EapMethod};

mod server_config;
pub use server_config::load_eap_tls_server_config;

const LENGTH_INCLUDED: u8 = 0x80;
const MORE_FRAGMENTS: u8 = 0x40;
const START: u8 = 0x20;
const EAP_TYPE_HEADER_LEN: usize = 5;
const FLAGS_FRAME_LEN: usize = EAP_TYPE_HEADER_LEN + 1;
const TOTAL_LEN_SIZE: usize = 4;
pub(crate) const MIN_FRAGMENT_FRAME_SIZE: usize = FLAGS_FRAME_LEN + TOTAL_LEN_SIZE + 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EapTlsPacket<'a> {
    Start,
    Ack,
    Data {
        total_len: Option<u32>,
        more_fragments: bool,
        data: &'a [u8],
    },
}

impl<'a> EapTlsPacket<'a> {
    pub fn parse(frame: &'a EapFrame, max_frame_size: usize) -> QidResult<Self> {
        let len = usize::from(frame.length);
        if len > max_frame_size
            || len.checked_sub(EAP_TYPE_HEADER_LEN) != Some(frame.method_data.len())
        {
            return Err(bad_request("invalid EAP-TLS frame length"));
        }
        if frame.method != Some(EapMethod::Tls) {
            return Err(bad_request("expected EAP-TLS Type 13"));
        }
        let (&flags, mut data) = frame
            .method_data
            .split_first()
            .ok_or_else(|| bad_request("missing EAP-TLS flags"))?;
        let packet = match flags {
            START if data.is_empty() => Self::Start,
            0 if data.is_empty() => Self::Ack,
            _ if flags & !(LENGTH_INCLUDED | MORE_FRAGMENTS) == 0 => {
                let total_len = if flags & LENGTH_INCLUDED != 0 {
                    let (length, rest) = data
                        .split_first_chunk::<TOTAL_LEN_SIZE>()
                        .ok_or_else(|| bad_request("missing EAP-TLS total length"))?;
                    data = rest;
                    Some(u32::from_be_bytes(*length))
                } else {
                    None
                };
                Self::Data {
                    total_len,
                    more_fragments: flags & MORE_FRAGMENTS != 0,
                    data,
                }
            }
            _ => return Err(bad_request("invalid EAP-TLS flags or Start payload")),
        };
        packet.validate(frame.code)?;
        Ok(packet)
    }

    pub fn encode(
        self,
        code: EapCode,
        identifier: u8,
        max_frame_size: usize,
    ) -> QidResult<EapFrame> {
        self.validate(code)?;
        let (mut flags, total_len, data) = match self {
            Self::Start => (START, None, &[][..]),
            Self::Ack => (0, None, &[][..]),
            Self::Data {
                total_len,
                more_fragments,
                data,
            } => (
                if more_fragments { MORE_FRAGMENTS } else { 0 },
                total_len,
                data,
            ),
        };
        if total_len.is_some() {
            flags |= LENGTH_INCLUDED;
        }
        let len = FLAGS_FRAME_LEN + TOTAL_LEN_SIZE * usize::from(total_len.is_some()) + data.len();
        let length = u16::try_from(len)
            .ok()
            .filter(|_| len <= max_frame_size)
            .ok_or_else(|| bad_request("EAP-TLS frame exceeds size limit"))?;
        let mut method_data = Vec::with_capacity(len - EAP_TYPE_HEADER_LEN);
        method_data.push(flags);
        if let Some(total_len) = total_len {
            method_data.extend_from_slice(&total_len.to_be_bytes());
        }
        method_data.extend_from_slice(data);
        Ok(EapFrame {
            code,
            identifier,
            length,
            method: Some(EapMethod::Tls),
            method_data,
        })
    }

    fn validate(self, code: EapCode) -> QidResult<()> {
        if !matches!(code, EapCode::Request | EapCode::Response) {
            return Err(bad_request("EAP-TLS requires Request or Response code"));
        }
        match self {
            Self::Start if code != EapCode::Request => {
                Err(bad_request("EAP-TLS Start requires Request code"))
            }
            Self::Data {
                total_len,
                more_fragments,
                data,
            } => {
                if data.is_empty() {
                    return Err(bad_request("empty EAP-TLS data fragment"));
                }
                if let Some(total_len) = total_len {
                    validate_length(data.len(), total_len as usize, more_fragments)?;
                }
                Ok(())
            }
            _ => Ok(()),
        }
    }
}

/// Split nonempty TLS data into packets. The limit includes the whole EAP frame;
/// the caller assigns identifiers and paces the fragments using EAP ACKs.
pub fn fragment_message(
    message: &[u8],
    max_message_len: usize,
    max_frame_size: usize,
) -> QidResult<impl Iterator<Item = EapTlsPacket<'_>>> {
    let mut cursor = FragmentCursor::new(message.len(), max_message_len, max_frame_size)?;
    Ok(std::iter::from_fn(move || cursor.next(message)))
}

// Shared by the borrowing iterator and the conversation's owned TLS flight.
struct FragmentCursor {
    capacity: usize,
    offset: usize,
    total_len: Option<u32>,
}

impl FragmentCursor {
    fn new(len: usize, max_message_len: usize, max_frame_size: usize) -> QidResult<Self> {
        if len == 0 || len > max_message_len {
            return Err(bad_request("invalid EAP-TLS message size"));
        }
        let capacity = max_frame_size
            .min(usize::from(u16::MAX))
            .saturating_sub(FLAGS_FRAME_LEN);
        let total_len = if len > capacity {
            if capacity <= TOTAL_LEN_SIZE {
                return Err(bad_request("EAP-TLS frame cannot fit a first fragment"));
            }
            Some(u32::try_from(len).map_err(|_| bad_request("EAP-TLS total length overflow"))?)
        } else {
            None
        };
        Ok(Self {
            capacity,
            offset: 0,
            total_len,
        })
    }

    fn next<'a>(&mut self, message: &'a [u8]) -> Option<EapTlsPacket<'a>> {
        let rest = &message[self.offset..];
        if rest.is_empty() {
            return None;
        }
        let total_len = self.total_len.take();
        let overhead = TOTAL_LEN_SIZE * usize::from(total_len.is_some());
        let (data, tail) = rest.split_at(rest.len().min(self.capacity - overhead));
        self.offset += data.len();
        Some(EapTlsPacket::Data {
            total_len,
            more_fragments: !tail.is_empty(),
            data,
        })
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum EapTlsReassembly {
    Start,
    Ack,
    NeedAck,
    Message(Vec<u8>),
}

/// Reassembles one direction of an exchange. The caller handles identifiers,
/// retransmissions, and ACKs traveling in the opposite direction.
pub struct EapTlsReassembler {
    max_message_len: usize,
    max_frame_size: usize,
    pending: Option<PartialMessage>,
}

struct PartialMessage {
    code: EapCode,
    total_len: usize,
    data: Vec<u8>,
}

impl EapTlsReassembler {
    pub fn new(max_message_len: usize, max_frame_size: usize) -> Self {
        Self {
            max_message_len,
            max_frame_size,
            pending: None,
        }
    }

    /// An error discards the pending message; the caller must abort the exchange.
    pub fn push(&mut self, frame: &EapFrame) -> QidResult<EapTlsReassembly> {
        let result = self.push_fragment(frame);
        if result.is_err() {
            self.pending = None;
        }
        result
    }

    fn push_fragment(&mut self, frame: &EapFrame) -> QidResult<EapTlsReassembly> {
        use EapTlsReassembly::{Ack, Message, NeedAck, Start};

        let (total_len, more_fragments, data) =
            match EapTlsPacket::parse(frame, self.max_frame_size)? {
                EapTlsPacket::Start if self.pending.is_none() => return Ok(Start),
                EapTlsPacket::Ack if self.pending.is_none() => return Ok(Ack),
                EapTlsPacket::Data {
                    total_len,
                    more_fragments,
                    data,
                } => (total_len, more_fragments, data),
                _ => return Err(bad_request("expected an EAP-TLS continuation fragment")),
            };
        let (len, total_len) =
            self.validate_data(frame.code, total_len, more_fragments, data.len())?;
        let mut pending = match self.pending.take() {
            Some(pending) => pending,
            None if !more_fragments => return Ok(Message(data.to_vec())),
            None => PartialMessage {
                code: frame.code,
                total_len,
                data: Vec::new(),
            },
        };
        if len > pending.data.capacity() {
            // Grow on received bytes, not on the peer's declaration alone.
            let capacity = (pending.data.capacity().saturating_mul(2))
                .max(len)
                .min(pending.total_len);
            pending
                .data
                .try_reserve_exact(capacity - pending.data.len())
                .map_err(|_| QidError::Internal {
                    message: "could not allocate EAP-TLS reassembly buffer".to_string(),
                })?;
        }
        pending.data.extend_from_slice(data);
        if more_fragments {
            self.pending = Some(pending);
            Ok(NeedAck)
        } else {
            Ok(Message(pending.data))
        }
    }

    fn validate_data(
        &self,
        code: EapCode,
        declared: Option<u32>,
        more_fragments: bool,
        data_len: usize,
    ) -> QidResult<(usize, usize)> {
        let (received, total_len) = match &self.pending {
            Some(pending) if declared.is_none() && code == pending.code => {
                (pending.data.len(), pending.total_len)
            }
            Some(_) => return Err(bad_request("invalid EAP-TLS continuation fragment")),
            None => {
                let total_len = match declared {
                    Some(total_len) => total_len as usize,
                    None if !more_fragments => data_len,
                    None => {
                        return Err(bad_request("first EAP-TLS fragment requires total length"));
                    }
                };
                if total_len > self.max_message_len {
                    return Err(bad_request("EAP-TLS message exceeds size limit"));
                }
                (0, total_len)
            }
        };
        let len = received
            .checked_add(data_len)
            .ok_or_else(|| bad_request("EAP-TLS data exceeds declared length"))?;
        validate_length(len, total_len, more_fragments)?;
        Ok((len, total_len))
    }
}

/// TLS bytes to send to the peer and the local TLS handshake status, not EAP success.
pub struct EapTlsHandshakeStep {
    pub tls_output: Vec<u8>,
    pub handshake_complete: bool,
}

/// Fatal EAP-TLS failure. `tls_output` contains Rustls's queued TLS alert when
/// one was generated; a caller must send it, then terminate the EAP exchange.
#[derive(Debug)]
pub struct EapTlsFatal {
    pub error: QidError,
    pub tls_output: Vec<u8>,
}

impl EapTlsFatal {
    fn without_alert(error: QidError) -> Self {
        Self {
            error,
            tls_output: Vec::new(),
        }
    }
}

impl std::fmt::Display for EapTlsFatal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.error)
    }
}

impl std::error::Error for EapTlsFatal {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.error)
    }
}

/// Drives a full, mutually authenticated TLS handshake without a transport.
/// Can emit the TLS 1.3 protected success indication, but leaves EAP framing,
/// pacing, timeouts, and the final EAP-Success exchange to the caller.
pub struct EapTlsServerSession {
    // A retained, completed connection has passed the full-handshake and
    // client certificate checks in `process`.
    connection: Option<ServerConnection>,
    max_input_len: usize,
    max_output_len: usize,
    protected_success_emitted: bool,
}

impl EapTlsServerSession {
    /// The supplied config is trusted to set the server identity, client trust,
    /// and protocol versions. A handshake without client authentication is
    /// rejected even if the configured verifier allows clients without a certificate.
    /// Limits apply to the TLS input and aggregate output of each `process` call,
    /// and the output limit also applies to the protected success indication.
    pub fn new(
        config: &ServerConfig,
        max_input_len: usize,
        max_output_len: usize,
    ) -> QidResult<Self> {
        if max_input_len == 0 || max_output_len == 0 {
            return Err(QidError::Config {
                message: "EAP-TLS input and output limits must be nonzero".into(),
            });
        }
        let mut config = config.clone();
        harden_eap_tls_config(&mut config);
        let connection =
            ServerConnection::new(Arc::new(config)).map_err(|error| QidError::Config {
                message: format!("invalid EAP-TLS server configuration: {error}"),
            })?;
        Ok(Self {
            connection: Some(connection),
            max_input_len,
            max_output_len,
            protected_success_emitted: false,
        })
    }

    /// Consumes a TLS byte chunk, which may span or split records. An empty
    /// chunk does not signal EOF. This driver rejects peer application data.
    /// An error discards the session; fatal TLS alerts are returned in
    /// [`EapTlsFatal::tls_output`].
    pub fn process(&mut self, mut input: &[u8]) -> Result<EapTlsHandshakeStep, EapTlsFatal> {
        let fail = |message: String| EapTlsFatal::without_alert(bad_request(&message));
        let fail_output =
            |message: String| EapTlsFatal::without_alert(QidError::Internal { message });
        let mut connection = self
            .connection
            .take()
            .ok_or_else(|| fail("EAP-TLS session has failed".to_string()))?;
        if input.len() > self.max_input_len {
            return Err(fail("EAP-TLS input exceeds size limit".to_string()));
        }
        let mut output_len = 0;
        while !input.is_empty() {
            let read = connection
                .read_tls(&mut input)
                .map_err(|error| fail(format!("could not read EAP-TLS input: {error}")))?;
            if read == 0 {
                return Err(fail("EAP-TLS input was not consumed".to_string()));
            }
            let state = match connection.process_new_packets() {
                Ok(state) => state,
                Err(error) => {
                    let message = format!("EAP-TLS handshake failed: {error}");
                    // Rustls queues a fatal alert for protocol errors. Drain it
                    // with the same bound as normal handshake output; never
                    // return a partial TLS record if the bound is too small.
                    let mut writer = BoundedWriter::new(self.max_output_len);
                    let output_error = connection
                        .wants_write()
                        .then(|| connection.write_tls(&mut writer).err())
                        .flatten();
                    let tls_output = if output_error.is_none() {
                        writer.into_inner()
                    } else {
                        Vec::new()
                    };
                    let message = match output_error {
                        Some(error) => {
                            format!("{message}; could not send fatal TLS alert: {error}")
                        }
                        None => message,
                    };
                    return Err(EapTlsFatal {
                        error: match error {
                            rustls::Error::InvalidCertificate(_)
                            | rustls::Error::NoCertificatesPresented => {
                                QidError::Unauthorized { message }
                            }
                            _ => bad_request(&message),
                        },
                        tls_output,
                    });
                }
            };
            if state.peer_has_closed() || state.plaintext_bytes_to_read() != 0 {
                return Err(fail(
                    "unexpected closure or application data in EAP-TLS handshake".to_string(),
                ));
            }
            output_len = state.tls_bytes_to_write();
            if output_len > self.max_output_len {
                return Err(fail_output("EAP-TLS output exceeds size limit".into()));
            }
        }
        let handshake_complete = !connection.is_handshaking();
        if handshake_complete
            && !(matches!(
                connection.handshake_kind(),
                Some(HandshakeKind::Full | HandshakeKind::FullWithHelloRetryRequest)
            ) && connection
                .peer_certificates()
                .is_some_and(|chain| !chain.is_empty()))
        {
            return Err(EapTlsFatal::without_alert(QidError::Unauthorized {
                message: "EAP-TLS requires a full handshake with client authentication".into(),
            }));
        }
        let mut tls_output = Vec::with_capacity(output_len);
        while connection.wants_write() {
            connection
                .write_tls(&mut tls_output)
                .map_err(|error| fail_output(format!("could not write EAP-TLS output: {error}")))?;
        }
        if tls_output.len() > self.max_output_len {
            return Err(fail_output("EAP-TLS output exceeds size limit".into()));
        }
        self.connection = Some(connection);
        Ok(EapTlsHandshakeStep {
            tls_output,
            handshake_complete,
        })
    }

    /// Returns the negotiated TLS version after a full authenticated handshake.
    pub fn protocol_version(&self) -> QidResult<ProtocolVersion> {
        self.authenticated_connection()?
            .protocol_version()
            .ok_or_else(|| bad_request("unsupported EAP-TLS protocol version"))
    }

    /// Emits RFC 9190's protected success indication (`0x00` as TLS application
    /// data) once, after `process` reports an authenticated TLS 1.3 handshake
    /// and only after the caller's authorization policy accepts the peer.
    /// Returns bounded encrypted TLS records, not an EAP-Success packet. The
    /// caller must complete the EAP exchange separately.
    /// Invalid calls leave the session unchanged; a TLS write or output error
    /// discards the session and returns no records.
    pub fn emit_protected_success_indication(&mut self) -> QidResult<Vec<u8>> {
        if self.is_failed() {
            return Err(bad_request("EAP-TLS session has failed"));
        }
        if self.protected_success_emitted {
            return Err(bad_request(
                "EAP-TLS protected success indication was already emitted",
            ));
        }
        if self.protocol_version()? != ProtocolVersion::TLSv1_3 {
            return Err(bad_request(
                "EAP-TLS protected success indication requires TLS 1.3",
            ));
        }
        let mut connection = self
            .connection
            .take()
            .ok_or_else(|| bad_request("no authenticated EAP-TLS handshake"))?;
        let fail = |error| {
            bad_request(&format!(
                "could not emit EAP-TLS protected success indication: {error}"
            ))
        };
        connection.writer().write_all(&[0x00]).map_err(fail)?;
        let mut writer = BoundedWriter::new(self.max_output_len);
        while connection.wants_write() {
            connection.write_tls(&mut writer).map_err(fail)?;
        }
        self.connection = Some(connection);
        self.protected_success_emitted = true;
        Ok(writer.into_inner())
    }

    /// True once a failure discarded the TLS connection.
    pub fn is_failed(&self) -> bool {
        self.connection.is_none()
    }

    /// Borrows the authenticated client's DER certificate chain, leaf first,
    /// after `process` reports a completed handshake.
    pub fn peer_certificate_chain(&self) -> QidResult<&[CertificateDer<'static>]> {
        self.authenticated_connection()?
            .peer_certificates()
            .ok_or_else(|| bad_request("no authenticated EAP-TLS client certificate"))
    }

    /// Exports only the MSK, after `process` reports a completed handshake.
    pub fn export_msk(&self) -> QidResult<Zeroizing<[u8; 64]>> {
        let connection = self.authenticated_connection()?;
        // RFC 5216 §2.3 / RFC 5705, and RFC 9190 §2.3 (context is EAP Type 13).
        let (label, context): (&[u8], Option<&[u8]>) = match connection.protocol_version() {
            Some(ProtocolVersion::TLSv1_2) => (b"client EAP encryption", None),
            Some(ProtocolVersion::TLSv1_3) => (b"EXPORTER_EAP_TLS_Key_Material", Some(&[0x0d])),
            _ => return Err(bad_request("unsupported EAP-TLS protocol version")),
        };
        let mut key_material = Zeroizing::new([0; 128]);
        connection
            .export_keying_material(&mut key_material[..], label, context)
            .map_err(|error| QidError::Internal {
                message: format!("could not export EAP-TLS key material: {error}"),
            })?;
        let mut msk = Zeroizing::new([0; 64]);
        msk.copy_from_slice(&key_material[..64]);
        Ok(msk)
    }

    fn authenticated_connection(&self) -> QidResult<&ServerConnection> {
        self.connection
            .as_ref()
            .filter(|connection| !connection.is_handshaking())
            .ok_or_else(|| bad_request("no authenticated EAP-TLS handshake"))
    }
}

/// Progress of a lock-step EAP-TLS conversation.
#[derive(Debug, PartialEq, Eq)]
pub enum EapTlsProgress {
    /// Deliver this EAP-Request and pass its matching response to the conversation.
    Request(EapFrame),
    /// The peer is authenticated. Apply caller policy before starting success.
    AuthorizationRequired,
    /// The method exchange is complete. The caller owns EAP-Success (using the
    /// final response's identifier) and any outer success, such as RADIUS Access-Accept.
    SuccessReady,
}

/// Drives one lock-step EAP-TLS conversation through authentication and the
/// version-specific success exchange. The caller delivers Requests in order
/// and handles timeouts, retransmissions, authorization, and EAP termination.
pub struct EapTlsConversation {
    exchange: Option<ConversationExchange>,
}

struct ConversationExchange {
    session: EapTlsServerSession,
    incoming: EapTlsReassembler,
    identifier: u8,
    state: ConversationState,
}

enum ConversationState {
    AwaitingData,
    Sending {
        output: Vec<u8>,
        cursor: FragmentCursor,
        final_ack: Option<Completion>,
    },
    AwaitingFinalAck(Completion),
    Complete(Completion),
}

#[derive(Clone, Copy)]
enum Completion {
    AuthorizationRequired,
    SuccessReady,
}

impl EapTlsConversation {
    /// Creates the conversation and returns its initial EAP-Request/Type 13
    /// Start. Input and output limits are per reassembled TLS flight; the
    /// frame limit applies in both directions and includes the EAP header.
    pub fn start(
        config: &ServerConfig,
        identifier: u8,
        max_input_len: usize,
        max_output_len: usize,
        max_frame_size: usize,
    ) -> QidResult<(Self, EapFrame)> {
        if max_frame_size < MIN_FRAGMENT_FRAME_SIZE {
            return Err(QidError::Config {
                message: "EAP-TLS frame limit must fit a first fragment".into(),
            });
        }
        let exchange = ConversationExchange {
            session: EapTlsServerSession::new(config, max_input_len, max_output_len)?,
            incoming: EapTlsReassembler::new(max_input_len, max_frame_size),
            identifier,
            state: ConversationState::AwaitingData,
        };
        let start = EapTlsPacket::Start.encode(EapCode::Request, identifier, max_frame_size)?;
        Ok((
            Self {
                exchange: Some(exchange),
            },
            start,
        ))
    }

    /// Consumes the response to the outstanding Request. A final TLS 1.2
    /// handshake flight or TLS 1.3 protected success indication must be
    /// acknowledged with a matching empty response after its last fragment.
    ///
    /// Any error terminates the conversation and discards its state, including
    /// pending fragments. The caller handles any raw TLS alert returned in
    /// [`EapTlsFatal::tls_output`]. Call only while a Request is outstanding.
    pub fn process(&mut self, response: &EapFrame) -> Result<EapTlsProgress, EapTlsFatal> {
        self.advance(|exchange| exchange.process(response))
    }

    /// Checks EAP framing and the current fragment/ACK expectations without
    /// consuming the outstanding Request or feeding TLS.
    pub(crate) fn validate_response(&self, response: &EapFrame) -> QidResult<()> {
        let exchange = self
            .exchange
            .as_ref()
            .ok_or_else(|| bad_request("EAP-TLS conversation has failed"))?;
        exchange.check_response_identifier(response)?;
        match exchange.state {
            ConversationState::AwaitingData => {
                let EapTlsPacket::Data {
                    total_len,
                    more_fragments,
                    data,
                } = EapTlsPacket::parse(response, exchange.incoming.max_frame_size)?
                else {
                    return Err(bad_request("expected EAP-TLS peer data"));
                };
                exchange.incoming.validate_data(
                    response.code,
                    total_len,
                    more_fragments,
                    data.len(),
                )?;
                Ok(())
            }
            ConversationState::Sending { .. } | ConversationState::AwaitingFinalAck(_) => {
                exchange.require_ack(response)
            }
            ConversationState::Complete(_) => Err(bad_request("no EAP-TLS Request outstanding")),
        }
    }

    /// Call once, after [`EapTlsProgress::AuthorizationRequired`] and only if
    /// the caller has already authorized the authenticated peer. For TLS 1.2
    /// this returns [`EapTlsProgress::SuccessReady`] immediately. For TLS 1.3
    /// it returns the first Request carrying the encrypted success indication;
    /// pass the peer's responses to [`Self::process`] until success is ready.
    /// An error terminates the conversation, just as with [`Self::process`].
    pub fn begin_success(&mut self) -> Result<EapTlsProgress, EapTlsFatal> {
        self.advance(ConversationExchange::begin_success)
    }

    fn advance(
        &mut self,
        step: impl FnOnce(&mut ConversationExchange) -> Result<EapTlsProgress, EapTlsFatal>,
    ) -> Result<EapTlsProgress, EapTlsFatal> {
        let mut exchange = self.exchange.take().ok_or_else(|| {
            EapTlsFatal::without_alert(bad_request("EAP-TLS conversation has failed"))
        })?;
        let next = step(&mut exchange)?;
        self.exchange = Some(exchange);
        Ok(next)
    }

    /// Borrows the authenticated peer chain from `AuthorizationRequired` onward.
    pub fn peer_certificate_chain(&self) -> QidResult<&[CertificateDer<'static>]> {
        self.authenticated_session()?.peer_certificate_chain()
    }

    /// Returns the negotiated version from `AuthorizationRequired` onward.
    pub fn protocol_version(&self) -> QidResult<ProtocolVersion> {
        self.authenticated_session()?.protocol_version()
    }

    /// Exports the MSK from `AuthorizationRequired` onward.
    pub fn export_msk(&self) -> QidResult<Zeroizing<[u8; 64]>> {
        self.authenticated_session()?.export_msk()
    }

    fn authenticated_session(&self) -> QidResult<&EapTlsServerSession> {
        self.exchange
            .as_ref()
            .filter(|exchange| {
                matches!(
                    exchange.state,
                    ConversationState::Complete(_)
                        | ConversationState::Sending {
                            final_ack: Some(Completion::SuccessReady),
                            ..
                        }
                        | ConversationState::AwaitingFinalAck(Completion::SuccessReady)
                )
            })
            .map(|exchange| &exchange.session)
            .ok_or_else(|| bad_request("no authenticated EAP-TLS conversation"))
    }
}

impl ConversationExchange {
    fn process(&mut self, response: &EapFrame) -> Result<EapTlsProgress, EapTlsFatal> {
        use ConversationState::{AwaitingData, AwaitingFinalAck, Complete, Sending};
        let without_alert = EapTlsFatal::without_alert;

        self.check_response_identifier(response)
            .map_err(without_alert)?;
        match std::mem::replace(&mut self.state, AwaitingData) {
            AwaitingData => match self.incoming.push(response).map_err(without_alert)? {
                EapTlsReassembly::NeedAck => self.request(EapTlsPacket::Ack),
                EapTlsReassembly::Message(input) => {
                    let step = self.session.process(&input)?;
                    let completion = Completion::AuthorizationRequired;
                    if step.tls_output.is_empty() {
                        if !step.handshake_complete {
                            return Err(without_alert(bad_request(
                                "EAP-TLS handshake made no progress",
                            )));
                        }
                        if self.session.protocol_version().map_err(without_alert)?
                            == ProtocolVersion::TLSv1_2
                        {
                            return Err(without_alert(bad_request(
                                "missing final TLS 1.2 handshake flight",
                            )));
                        }
                        return Ok(self.complete(completion));
                    }
                    self.send_flight(
                        step.tls_output,
                        step.handshake_complete.then_some(completion),
                    )
                }
                _ => Err(without_alert(bad_request("expected EAP-TLS peer data"))),
            },
            Sending {
                output,
                cursor,
                final_ack,
            } => {
                self.require_ack(response).map_err(without_alert)?;
                self.send_fragment(output, cursor, final_ack)
            }
            AwaitingFinalAck(completion) => {
                self.require_ack(response).map_err(without_alert)?;
                Ok(self.complete(completion))
            }
            Complete(_) => Err(without_alert(bad_request("no EAP-TLS Request outstanding"))),
        }
    }

    fn begin_success(&mut self) -> Result<EapTlsProgress, EapTlsFatal> {
        let without_alert = EapTlsFatal::without_alert;
        if !matches!(
            self.state,
            ConversationState::Complete(Completion::AuthorizationRequired)
        ) {
            return Err(without_alert(bad_request(
                "EAP-TLS success can only start once, after authentication",
            )));
        }
        let completion = Completion::SuccessReady;
        match self.session.protocol_version().map_err(without_alert)? {
            ProtocolVersion::TLSv1_2 => Ok(self.complete(completion)),
            ProtocolVersion::TLSv1_3 => {
                let records = self
                    .session
                    .emit_protected_success_indication()
                    .map_err(without_alert)?;
                self.send_flight(records, Some(completion))
            }
            _ => Err(without_alert(bad_request(
                "unsupported EAP-TLS protocol version",
            ))),
        }
    }

    fn complete(&mut self, completion: Completion) -> EapTlsProgress {
        self.state = ConversationState::Complete(completion);
        match completion {
            Completion::AuthorizationRequired => EapTlsProgress::AuthorizationRequired,
            Completion::SuccessReady => EapTlsProgress::SuccessReady,
        }
    }

    fn send_flight(
        &mut self,
        output: Vec<u8>,
        final_ack: Option<Completion>,
    ) -> Result<EapTlsProgress, EapTlsFatal> {
        let cursor = FragmentCursor::new(
            output.len(),
            self.session.max_output_len,
            self.incoming.max_frame_size,
        )
        .map_err(EapTlsFatal::without_alert)?;
        self.send_fragment(output, cursor, final_ack)
    }

    fn check_response_identifier(&self, response: &EapFrame) -> QidResult<()> {
        if response.code != EapCode::Response || response.identifier != self.identifier {
            return Err(bad_request(
                "expected EAP-Response with the outstanding identifier",
            ));
        }
        Ok(())
    }

    fn require_ack(&self, response: &EapFrame) -> QidResult<()> {
        match EapTlsPacket::parse(response, self.incoming.max_frame_size)? {
            EapTlsPacket::Ack => Ok(()),
            _ => Err(bad_request("expected an empty EAP-TLS ACK")),
        }
    }

    fn send_fragment(
        &mut self,
        output: Vec<u8>,
        mut cursor: FragmentCursor,
        final_ack: Option<Completion>,
    ) -> Result<EapTlsProgress, EapTlsFatal> {
        let packet = cursor.next(&output).ok_or_else(|| {
            EapTlsFatal::without_alert(bad_request("missing EAP-TLS server fragment"))
        })?;
        let next = self.request(packet)?;
        self.state = if cursor.offset < output.len() {
            ConversationState::Sending {
                output,
                cursor,
                final_ack,
            }
        } else if let Some(completion) = final_ack {
            ConversationState::AwaitingFinalAck(completion)
        } else {
            ConversationState::AwaitingData
        };
        Ok(next)
    }

    fn request(&mut self, packet: EapTlsPacket<'_>) -> Result<EapTlsProgress, EapTlsFatal> {
        let identifier = self.identifier.wrapping_add(1);
        let frame = packet
            .encode(EapCode::Request, identifier, self.incoming.max_frame_size)
            .map_err(EapTlsFatal::without_alert)?;
        self.identifier = identifier;
        Ok(EapTlsProgress::Request(frame))
    }
}

struct BoundedWriter {
    bytes: Vec<u8>,
    limit: usize,
}

impl BoundedWriter {
    fn new(limit: usize) -> Self {
        Self {
            bytes: Vec::new(),
            limit,
        }
    }

    fn into_inner(self) -> Vec<u8> {
        self.bytes
    }
}

impl Write for BoundedWriter {
    fn write(&mut self, input: &[u8]) -> io::Result<usize> {
        if input.is_empty() {
            return Ok(0);
        }
        let available = self.limit.saturating_sub(self.bytes.len());
        if available == 0 {
            return Err(io::Error::new(
                io::ErrorKind::WriteZero,
                "EAP-TLS output exceeds size limit",
            ));
        }
        if input.len() > available {
            return Err(io::Error::new(
                io::ErrorKind::WriteZero,
                "EAP-TLS output exceeds size limit",
            ));
        }
        self.bytes.extend_from_slice(input);
        Ok(input.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn harden_eap_tls_config(config: &mut ServerConfig) {
    config.session_storage = Arc::new(NoServerSessionStorage {});
    config.ticketer = Arc::new(NoTickets);
    config.send_tls13_tickets = 0;
    config.max_tls13_tickets = 0;
    config.max_early_data_size = 0;
    config.key_log = Arc::new(NoKeyLog {});
    config.enable_secret_extraction = false;
}

// Rustls's disabled stateless ticketer isn't public.
#[derive(Debug)]
struct NoTickets;

impl ProducesTickets for NoTickets {
    fn enabled(&self) -> bool {
        false
    }

    fn lifetime(&self) -> u32 {
        0
    }

    fn encrypt(&self, _: &[u8]) -> Option<Vec<u8>> {
        None
    }

    fn decrypt(&self, _: &[u8]) -> Option<Vec<u8>> {
        None
    }
}

fn validate_length(len: usize, total_len: usize, more_fragments: bool) -> QidResult<()> {
    if (more_fragments && len < total_len) || (!more_fragments && len == total_len) {
        Ok(())
    } else {
        Err(bad_request("EAP-TLS data does not match declared length"))
    }
}

fn bad_request(message: &str) -> QidError {
    QidError::BadRequest {
        message: message.to_string(),
    }
}

#[cfg(test)]
#[path = "eap_tls/tests.rs"]
mod tests;
