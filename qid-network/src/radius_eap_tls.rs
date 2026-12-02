//! EAP-TLS RADIUS session coordination and RFC 2548 MPPE key encoding.
//!
//! The coordinator remains separate from policy and RADIUS encoding: it stops
//! at `SuccessReady` and preserves the MSK in bounded zeroizing state. The caller
//! authorizes the certificate, exports the MSK, and encodes the final response;
//! an opaque RadSec success response may be cached in that same bounded session.

use std::{
    collections::{BTreeSet, HashMap},
    sync::Arc,
    time::Duration,
};

use qid_core::error::{QidError, QidResult};
use rustls::{ProtocolVersion, ServerConfig, pki_types::CertificateDer};
use tokio::time::Instant;
use zeroize::Zeroizing;

use crate::eap_tls::{EapTlsConversation, EapTlsFatal, EapTlsProgress, MIN_FRAGMENT_FRAME_SIZE};
use crate::server::{
    RadiusAccessDecision, RadiusAccessRequestContext, eap_request_frame, encode_radius_response,
    require_radius_v11_access_request, verify_radius_access_request,
};
mod mppe;
pub use mppe::{encode_eap_tls_mppe_keys, encode_eap_tls_mppe_keys_v11};

use crate::{
    EapCode, EapFrame, EapMethod, RADIUS_HEADER_LEN, RADIUS_MAX_ATTRIBUTE_VALUE_LEN,
    RADIUS_MAX_PACKET_LEN, RadiusAttribute, RadiusCode, attrs,
    radius_v11::{encode_radius_v11_packet, parse_radius_v11_packet},
};

type State = [u8; 32];
type InitialRequest = (RadiusAccessRequestContext, Arc<[u8]>);
const TLV_HEADER: usize = 2;
// Reserve State and the mandatory 16-byte Message-Authenticator before splitting EAP.
const EAP_BUDGET: usize =
    RADIUS_MAX_PACKET_LEN - RADIUS_HEADER_LEN - size_of::<State>() - 16 - 2 * TLV_HEADER;

/// Maximum full EAP-TLS frame size (including its EAP header) that fits in a
/// RADIUS packet after reserving the RADIUS header, the session's 32-byte State,
/// the mandatory 16-byte Message-Authenticator, and all attribute headers
/// (including those for the split EAP-Message attributes).
pub const MAX_RADIUS_EAP_TLS_FRAME_SIZE: usize =
    EAP_BUDGET - TLV_HEADER * EAP_BUDGET.div_ceil(RADIUS_MAX_ATTRIBUTE_VALUE_LEN + TLV_HEADER);

/// Explicit limits. TTL runs from admission, regardless of retries or progress.
pub struct RadiusEapTlsLimits {
    pub max_sessions: usize,
    pub session_ttl: Duration,
    pub max_tls_input_len: usize,
    pub max_tls_output_len: usize,
    /// Full EAP frame size, including its header, in both directions.
    pub max_eap_frame_size: usize,
}

/// Information needed to reply to the latest authenticated Access-Request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RadiusEapTlsReply {
    pub header: RadiusEapTlsReplyHeader,
    pub eap_identifier: u8,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RadiusEapTlsReplyHeader {
    Legacy {
        identifier: u8,
        request_authenticator: [u8; 16],
    },
    V11 {
        token: [u8; 4],
    },
}

/// An error from the coordinator. A TLS protocol failure preserves any Rustls
/// alert bytes for the outer EAP/RADIUS layer; the failed session is removed.
#[derive(Debug)]
pub struct RadiusEapTlsError {
    error: QidError,
    reply: Option<RadiusEapTlsReply>,
    tls_output: Vec<u8>,
}

impl RadiusEapTlsError {
    pub fn error(&self) -> &QidError {
        &self.error
    }

    /// Reply context when the error followed an authenticated request or an
    /// authorization action on an existing session.
    pub fn reply(&self) -> Option<&RadiusEapTlsReply> {
        self.reply.as_ref()
    }

    /// Raw TLS output (usually a fatal alert) that the caller may frame and
    /// deliver before terminating the EAP exchange.
    pub fn tls_output(&self) -> &[u8] {
        &self.tls_output
    }

    fn with_reply(error: QidError, reply: Option<RadiusEapTlsReply>) -> Self {
        Self {
            error,
            reply,
            tls_output: Vec::new(),
        }
    }

    fn fatal(fatal: EapTlsFatal, reply: Option<RadiusEapTlsReply>) -> Self {
        Self {
            error: fatal.error,
            reply,
            tls_output: fatal.tls_output,
        }
    }
}

impl From<QidError> for RadiusEapTlsError {
    fn from(error: QidError) -> Self {
        Self::with_reply(error, None)
    }
}

impl std::fmt::Display for RadiusEapTlsError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.error.fmt(f)
    }
}

impl std::error::Error for RadiusEapTlsError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.error)
    }
}

pub struct RadiusEapTlsChallenge {
    session: State,
    attributes: Vec<(u8, Vec<u8>)>,
    reply: RadiusEapTlsReply,
}

impl RadiusEapTlsChallenge {
    pub fn decision(&self) -> RadiusAccessDecision {
        RadiusAccessDecision::Challenge {
            attributes: self.attributes.clone(),
        }
    }

    pub fn attributes(&self) -> &[(u8, Vec<u8>)] {
        &self.attributes
    }

    /// Sign a legacy challenge with the shared secret of the triggering request.
    pub fn encode(&self, shared_secret: &[u8]) -> QidResult<Vec<u8>> {
        let RadiusEapTlsReplyHeader::Legacy {
            identifier,
            request_authenticator,
        } = self.reply.header
        else {
            return Err(bad_request("RADIUS/1.1 challenges are not signed"));
        };
        encode_radius_response(
            identifier,
            &request_authenticator,
            RadiusCode::AccessChallenge,
            self.attributes.clone(),
            shared_secret,
        )
    }
}

/// An authenticated peer awaiting the caller's authorization decision.
pub struct RadiusEapTlsAuthorization {
    session: State,
    reply: RadiusEapTlsReply,
    peer_chain: Vec<CertificateDer<'static>>,
    protocol_version: ProtocolVersion,
}

impl RadiusEapTlsAuthorization {
    /// Reply context for the authenticated request that triggered authorization.
    pub fn reply(&self) -> &RadiusEapTlsReply {
        &self.reply
    }

    pub fn peer_certificate_chain(&self) -> &[CertificateDer<'static>] {
        &self.peer_chain
    }

    /// Negotiated TLS version for version-specific authorization policy.
    pub fn protocol_version(&self) -> ProtocolVersion {
        self.protocol_version
    }
}

/// Method-complete handle. The caller owns the final RADIUS/EAP response and
/// must export the MSK explicitly via [`RadiusEapTlsCoordinator::export_msk`].
/// The handle carries no key material; the MSK stays in the coordinator in
/// bounded zeroizing state until expiry, eviction, or removal.
pub struct RadiusEapTlsSuccess {
    session: State,
    reply: RadiusEapTlsReply,
    protocol_version: ProtocolVersion,
}

impl RadiusEapTlsSuccess {
    /// Reply context for the latest authenticated request.
    pub fn reply(&self) -> &RadiusEapTlsReply {
        &self.reply
    }

    /// Negotiated TLS version for version-specific revocation/policy handling.
    pub fn protocol_version(&self) -> ProtocolVersion {
        self.protocol_version
    }
}

pub enum RadiusEapTlsOutcome {
    Challenge(RadiusEapTlsChallenge),
    AuthorizationRequired(RadiusEapTlsAuthorization),
    /// The method is complete. The caller owns the final RADIUS/EAP response.
    /// Export the MSK via the coordinator; this crate never emits
    /// `Access-Accept`, `EAP-Success`, or MPPE attributes.
    SuccessReady(RadiusEapTlsSuccess),
}

impl RadiusEapTlsOutcome {
    /// Reply context for the authenticated request that produced this outcome.
    pub fn reply(&self) -> &RadiusEapTlsReply {
        match self {
            Self::Challenge(challenge) => &challenge.reply,
            Self::AuthorizationRequired(authorization) => authorization.reply(),
            Self::SuccessReady(success) => success.reply(),
        }
    }
}

/// Bounded RADIUS EAP-TLS session store. State and replays bind to the
/// transport context: the observed UDP source address and port, or the
/// authenticated RadSec client leaf fingerprint (including across connections).
///
/// Each new challenge rotates State so that an older request cannot become
/// current even if the one-byte EAP identifier wraps. Only the latest
/// authenticated RADIUS packet (within its declared Length) can be replayed.
/// Success preserves the MSK in bounded zeroizing state; up to `max_sessions`
/// lightweight success receipts remain until their original deadline or eviction.
/// Session removal drops the TLS conversation, the stored MSK (via `Zeroizing`),
/// and any caller-encoded RadSec success response.
pub struct RadiusEapTlsCoordinator {
    config: Arc<ServerConfig>,
    limits: RadiusEapTlsLimits,
    sessions: HashMap<State, Session>,
    initial: HashMap<InitialRequest, State>,
    tokens: HashMap<State, State>,
    deadlines: BTreeSet<(Instant, State)>,
    completed: BTreeSet<(Instant, State)>,
}

struct Session {
    initial: InitialRequest,
    deadline: Instant,
    conversation: Option<Box<EapTlsConversation>>,
    outstanding: Option<State>,
    latest: Request,
    outcome: Arc<RadiusEapTlsOutcome>,
    msk: Option<Zeroizing<[u8; 64]>>,
    radsec_success_response: Option<Zeroizing<Vec<u8>>>,
}

struct Request {
    state: Option<State>,
    wire: Arc<[u8]>,
    reply: RadiusEapTlsReply,
}

impl RadiusEapTlsCoordinator {
    pub fn new(config: Arc<ServerConfig>, limits: RadiusEapTlsLimits) -> QidResult<Self> {
        if limits.max_sessions == 0
            || limits.session_ttl.is_zero()
            || Instant::now().checked_add(limits.session_ttl).is_none()
            || limits.max_tls_input_len == 0
            || limits.max_tls_output_len == 0
            || !(MIN_FRAGMENT_FRAME_SIZE..=MAX_RADIUS_EAP_TLS_FRAME_SIZE)
                .contains(&limits.max_eap_frame_size)
        {
            return Err(QidError::Config {
                message: "invalid RADIUS EAP-TLS session, TTL, or frame/flight limit".into(),
            });
        }
        Ok(Self {
            config,
            limits,
            sessions: HashMap::new(),
            initial: HashMap::new(),
            tokens: HashMap::new(),
            deadlines: BTreeSet::new(),
            completed: BTreeSet::new(),
        })
    }

    /// Verify the Message-Authenticator before touching the store. Invalid
    /// RADIUS/EAP framing, stale State and mismatched IDs leave live exchanges
    /// intact. A TLS failure after accepting a well-framed response aborts
    /// that exchange and preserves any fatal alert in [`RadiusEapTlsError`].
    pub fn handle_access_request_bytes(
        &mut self,
        bytes: &[u8],
        shared_secret: &[u8],
        context: RadiusAccessRequestContext,
    ) -> Result<Arc<RadiusEapTlsOutcome>, RadiusEapTlsError> {
        let (packet, wire) = verify_radius_access_request(bytes, shared_secret)?;
        self.handle_access_request(
            &packet.attributes,
            wire,
            RadiusEapTlsReplyHeader::Legacy {
                identifier: packet.identifier,
                request_authenticator: packet.authenticator,
            },
            context,
        )
    }

    /// Process a RADIUS/1.1 Access-Request after TLS client authentication and pinning.
    pub fn handle_v11_access_request_bytes(
        &mut self,
        bytes: &[u8],
        context: RadiusAccessRequestContext,
    ) -> Result<Arc<RadiusEapTlsOutcome>, RadiusEapTlsError> {
        let mut packet = parse_radius_v11_packet(bytes)?;
        require_radius_v11_access_request(packet.code, context)?;
        packet.ignore_message_authenticator();
        // Ignored fields must not affect the identity of an exact EAP replay.
        let wire = encode_radius_v11_packet(&packet)?;
        self.handle_access_request(
            &packet.attributes,
            &wire,
            RadiusEapTlsReplyHeader::V11 {
                token: packet.token,
            },
            context,
        )
    }

    fn handle_access_request(
        &mut self,
        attributes: &[RadiusAttribute<'_>],
        wire: &[u8],
        header: RadiusEapTlsReplyHeader,
        context: RadiusAccessRequestContext,
    ) -> Result<Arc<RadiusEapTlsOutcome>, RadiusEapTlsError> {
        let frame = eap_request_frame(attributes)?
            .filter(|frame| frame.code == EapCode::Response)
            .ok_or_else(|| bad_request("expected RADIUS EAP-Response"))?;
        let mut states = attributes.iter().filter(|attr| attr.kind == attrs::STATE);
        let state = states
            .next()
            .map(|attr| {
                State::try_from(attr.value).map_err(|_| bad_request("invalid RADIUS EAP-TLS State"))
            })
            .transpose()?;
        if states.next().is_some() {
            return Err(bad_request("duplicate RADIUS EAP-TLS State").into());
        }
        let now = Instant::now();
        self.expire_at(now);
        let reply = RadiusEapTlsReply {
            header,
            eap_identifier: frame.identifier,
        };
        let Some(state) = state else {
            if frame.method != Some(EapMethod::Identity) {
                return Err(bad_request("initial EAP response must be Identity").into());
            }
            let initial = (context, Arc::from(wire));
            if let Some(id) = self.initial.get(&initial) {
                return Ok(self.sessions[id].replay(None, wire)?);
            }
            return self.start(now, initial, reply);
        };
        let id = *self.tokens.get(&state).ok_or_else(unknown_state)?;
        let session = &self.sessions[&id];
        if session.initial.0 != context
            || std::mem::discriminant(&session.latest.reply.header)
                != std::mem::discriminant(&header)
        {
            return Err(unknown_state().into());
        }
        if session.outstanding != Some(state) {
            return Ok(session.replay(Some(state), wire)?);
        }
        session
            .conversation
            .as_ref()
            .ok_or_else(unknown_state)?
            .validate_response(&frame)?;
        let request = Request {
            state: Some(state),
            wire: Arc::from(wire),
            reply,
        };
        self.advance(id, Some(request), |conversation| {
            conversation.process(&frame)
        })
    }

    /// Call once, and only after externally authorizing the authenticated
    /// certificate chain (see [`RadiusEapTlsAuthorization::protocol_version`]).
    /// TLS 1.3 may need more challenges; TLS 1.2 completes
    /// immediately. The triggering request now replays this new outcome.
    pub fn begin_success(
        &mut self,
        authorization: &RadiusEapTlsAuthorization,
    ) -> Result<Arc<RadiusEapTlsOutcome>, RadiusEapTlsError> {
        self.expire();
        let id = authorization.session;
        self.require_pending_authorization(id)?;
        self.advance(id, None, EapTlsConversation::begin_success)
    }

    /// Release an exchange for which the caller will not begin success.
    /// Drops the TLS conversation and any stored MSK.
    pub fn discard(&mut self, authorization: &RadiusEapTlsAuthorization) -> QidResult<()> {
        self.expire();
        self.require_pending_authorization(authorization.session)?;
        self.remove(authorization.session);
        Ok(())
    }

    /// Release an exchange whose current outcome cannot be used to reply.
    /// A stale outcome cannot discard a newer exchange step.
    pub fn discard_outcome(&mut self, outcome: &Arc<RadiusEapTlsOutcome>) {
        let id = match &**outcome {
            RadiusEapTlsOutcome::Challenge(challenge) => challenge.session,
            RadiusEapTlsOutcome::AuthorizationRequired(authorization) => authorization.session,
            RadiusEapTlsOutcome::SuccessReady(success) => success.session,
        };
        if self
            .sessions
            .get(&id)
            .is_some_and(|session| Arc::ptr_eq(outcome, &session.outcome))
        {
            self.remove(id);
        }
    }

    /// Export the MSK for a method-complete handle. Succeeds only while the
    /// matching session is still stored as `SuccessReady`; the cached
    /// duplicate outcome (`Arc` clone via replay) exports the same bytes.
    /// Expiry or eviction makes the handle fail. The caller never sees the
    /// stored copy, only a fresh `Zeroizing` duplicate.
    pub fn export_msk(&mut self, success: &RadiusEapTlsSuccess) -> QidResult<Zeroizing<[u8; 64]>> {
        self.expire();
        let session = self
            .sessions
            .get(&success.session)
            .ok_or_else(unknown_state)?;
        let stored = session.msk.as_ref().ok_or_else(unknown_state)?;
        match &*session.outcome {
            RadiusEapTlsOutcome::SuccessReady(expected)
                if expected.session == success.session
                    && expected.reply == success.reply
                    && expected.protocol_version == success.protocol_version =>
            {
                let mut out = Zeroizing::new([0u8; 64]);
                out.copy_from_slice(stored.as_slice());
                Ok(out)
            }
            _ => Err(unknown_state()),
        }
    }

    /// Read the caller-encoded response for the exact current RadSec success
    /// outcome, including on authenticated replay of the latest request. The
    /// coordinator has already bound that outcome to the outer TLS leaf.
    pub fn cached_radsec_success_response(
        &mut self,
        outcome: &Arc<RadiusEapTlsOutcome>,
    ) -> Option<&[u8]> {
        self.radsec_success_session(outcome)?
            .radsec_success_response
            .as_ref()
            .map(|response| response.as_slice())
    }

    /// Retain the first encoded response for the exact current RadSec success
    /// outcome and return its bytes. The response is opaque to the coordinator
    /// and stays with the session without extending its lifetime.
    pub fn cache_radsec_success_response(
        &mut self,
        outcome: &Arc<RadiusEapTlsOutcome>,
        response: Vec<u8>,
    ) -> QidResult<Vec<u8>> {
        if response.len() > RADIUS_MAX_PACKET_LEN {
            return Err(bad_request("RADIUS EAP-TLS response exceeds packet limit"));
        }
        let session = self
            .radsec_success_session(outcome)
            .ok_or_else(unknown_state)?;
        let response = Zeroizing::new(response);
        Ok(session
            .radsec_success_response
            .get_or_insert(response)
            .as_slice()
            .to_vec())
    }

    fn radsec_success_session(
        &mut self,
        outcome: &Arc<RadiusEapTlsOutcome>,
    ) -> Option<&mut Session> {
        self.expire();
        let RadiusEapTlsOutcome::SuccessReady(success) = &**outcome else {
            return None;
        };
        let session = self.sessions.get_mut(&success.session)?;
        (matches!(session.initial.0, RadiusAccessRequestContext::Tls { .. })
            && Arc::ptr_eq(outcome, &session.outcome))
        .then_some(session)
    }

    /// Remove expired records in deadline order, without scanning live ones.
    /// Called automatically on verified packet processing and authorization
    /// operations.
    ///
    /// Idle cleanup seam: this library owns no socket, runtime, or background
    /// task, so the transport owns the single idle timer. Arm it to
    /// [`Self::next_expiry`], call [`Self::expire`] (or deterministic
    /// [`Self::expire_at`]) when it fires, and cancel it on shutdown. No
    /// per-session tasks are spawned; expiry always processes the internal
    /// deadline index in order. Expiry drops the TLS conversation and the
    /// stored zeroizing MSK.
    pub fn expire(&mut self) -> usize {
        self.expire_at(Instant::now())
    }

    /// Deterministic expiry for tests and owner-driven idle timers.
    pub fn expire_at(&mut self, now: Instant) -> usize {
        let mut removed = 0;
        while let Some(&(deadline, id)) = self.deadlines.first() {
            if deadline > now {
                break;
            }
            self.remove(id);
            removed += 1;
        }
        removed
    }

    /// Earliest deadline across live and method-complete sessions, if any.
    /// Returns `None` when the store is empty. The owner arms its single idle
    /// timer to this instant; shutdown cancels that timer.
    pub fn next_expiry(&self) -> Option<Instant> {
        self.deadlines.first().map(|(deadline, _)| *deadline)
    }

    fn start(
        &mut self,
        now: Instant,
        initial: InitialRequest,
        reply: RadiusEapTlsReply,
    ) -> Result<Arc<RadiusEapTlsOutcome>, RadiusEapTlsError> {
        if self.sessions.len() - self.completed.len() >= self.limits.max_sessions {
            return Err(RadiusEapTlsError::with_reply(
                QidError::TooManyRequests {
                    message: "RADIUS EAP-TLS session store is full".into(),
                },
                Some(reply),
            ));
        }
        let deadline = now.checked_add(self.limits.session_ttl).ok_or_else(|| {
            RadiusEapTlsError::with_reply(
                QidError::Config {
                    message: "RADIUS EAP-TLS session TTL exceeds the clock range".into(),
                },
                Some(reply),
            )
        })?;
        let id = self
            .fresh_state()
            .map_err(|error| RadiusEapTlsError::with_reply(error, Some(reply)))?;
        let (conversation, frame) = EapTlsConversation::start(
            &self.config,
            reply.eap_identifier.wrapping_add(1),
            self.limits.max_tls_input_len,
            self.limits.max_tls_output_len,
            self.limits.max_eap_frame_size,
        )
        .map_err(|error| RadiusEapTlsError::with_reply(error, Some(reply)))?;
        let outcome = challenge(id, id, frame, reply);
        self.deadlines.insert((deadline, id));
        self.tokens.insert(id, id);
        self.initial.insert(initial.clone(), id);
        self.sessions.insert(
            id,
            Session {
                latest: Request {
                    state: None,
                    wire: Arc::clone(&initial.1),
                    reply,
                },
                initial,
                deadline,
                conversation: Some(Box::new(conversation)),
                outstanding: Some(id),
                outcome: Arc::clone(&outcome),
                msk: None,
                radsec_success_response: None,
            },
        );
        Ok(outcome)
    }

    fn advance(
        &mut self,
        id: State,
        request: Option<Request>,
        step: impl FnOnce(&mut EapTlsConversation) -> Result<EapTlsProgress, EapTlsFatal>,
    ) -> Result<Arc<RadiusEapTlsOutcome>, RadiusEapTlsError> {
        let reply = request
            .as_ref()
            .map(|request| request.reply)
            .or_else(|| self.sessions.get(&id).map(|session| session.latest.reply));
        let progress = {
            let session = self.sessions.get_mut(&id).ok_or_else(unknown_state)?;
            let conversation = session
                .conversation
                .as_deref_mut()
                .ok_or_else(unknown_state)?;
            step(conversation)
        };
        let progress = match progress {
            Ok(progress) => progress,
            Err(fatal) => {
                self.remove(id);
                return Err(RadiusEapTlsError::fatal(fatal, reply));
            }
        };
        match progress {
            EapTlsProgress::Request(frame) => {
                // Only a new EAP-Request needs fresh State randomness.
                let next = match self.fresh_state() {
                    Ok(next) => next,
                    Err(error) => {
                        self.remove(id);
                        return Err(RadiusEapTlsError::with_reply(error, reply));
                    }
                };
                let outcome = {
                    let session = self.sessions.get_mut(&id).ok_or_else(unknown_state)?;
                    if let Some(req) = request {
                        if let Some(previous) = session.latest.state {
                            self.tokens.remove(&previous);
                        }
                        session.latest = req;
                    }
                    session.outstanding = Some(next);
                    let reply = session.latest.reply;
                    let outcome = challenge(id, next, frame, reply);
                    session.outcome = Arc::clone(&outcome);
                    outcome
                };
                self.tokens.insert(next, id);
                Ok(outcome)
            }
            EapTlsProgress::AuthorizationRequired => {
                let fetched: QidResult<(Vec<CertificateDer<'static>>, ProtocolVersion)> = {
                    let session = self.sessions.get(&id).ok_or_else(unknown_state)?;
                    let conversation = session.conversation.as_deref().ok_or_else(unknown_state)?;
                    let chain = conversation
                        .peer_certificate_chain()
                        .map(|chain| chain.to_vec());
                    let version = conversation.protocol_version();
                    match (chain, version) {
                        (Ok(chain), Ok(version)) => Ok((chain, version)),
                        (Err(error), _) | (_, Err(error)) => Err(error),
                    }
                };
                let (chain, version) = match fetched {
                    Ok(fetched) => fetched,
                    Err(error) => {
                        self.remove(id);
                        return Err(RadiusEapTlsError::with_reply(error, reply));
                    }
                };
                let outcome = {
                    let session = self.sessions.get_mut(&id).ok_or_else(unknown_state)?;
                    // The outstanding State becomes the replay alias. begin_success
                    // has no outstanding State or new request.
                    if let Some(req) = request {
                        if let Some(previous) = session.latest.state {
                            self.tokens.remove(&previous);
                        }
                        session.latest = req;
                    }
                    session.outstanding = None;
                    let outcome = Arc::new(RadiusEapTlsOutcome::AuthorizationRequired(
                        RadiusEapTlsAuthorization {
                            session: id,
                            reply: session.latest.reply,
                            peer_chain: chain,
                            protocol_version: version,
                        },
                    ));
                    session.outcome = Arc::clone(&outcome);
                    outcome
                };
                Ok(outcome)
            }
            EapTlsProgress::SuccessReady => {
                let fetched: QidResult<(ProtocolVersion, Zeroizing<[u8; 64]>)> = {
                    let session = self.sessions.get(&id).ok_or_else(unknown_state)?;
                    let conversation = session.conversation.as_deref().ok_or_else(unknown_state)?;
                    let version = conversation.protocol_version();
                    let msk = conversation.export_msk();
                    match (version, msk) {
                        (Ok(version), Ok(msk)) => Ok((version, msk)),
                        (Err(error), _) | (_, Err(error)) => Err(error),
                    }
                };
                let (version, msk) = match fetched {
                    Ok(fetched) => fetched,
                    Err(error) => {
                        self.remove(id);
                        return Err(RadiusEapTlsError::with_reply(error, reply));
                    }
                };
                let (deadline, outcome) = {
                    let session = self.sessions.get_mut(&id).ok_or_else(unknown_state)?;
                    if let Some(req) = request {
                        if let Some(previous) = session.latest.state {
                            self.tokens.remove(&previous);
                        }
                        session.latest = req;
                    }
                    session.outstanding = None;
                    let reply = session.latest.reply;
                    session.msk = Some(msk);
                    // Drop the conversation only after the MSK and version are
                    // preserved; the outer layer owns the final response.
                    session.conversation = None;
                    let outcome =
                        Arc::new(RadiusEapTlsOutcome::SuccessReady(RadiusEapTlsSuccess {
                            session: id,
                            reply,
                            protocol_version: version,
                        }));
                    session.outcome = Arc::clone(&outcome);
                    (session.deadline, outcome)
                };
                if self.completed.len() == self.limits.max_sessions
                    && let Some(&(_, oldest)) = self.completed.first()
                {
                    // Eviction drops the oldest stored MSK via `Zeroizing`.
                    self.remove(oldest);
                }
                self.completed.insert((deadline, id));
                Ok(outcome)
            }
        }
    }

    fn require_pending_authorization(&self, id: State) -> QidResult<()> {
        match self.sessions.get(&id).map(|session| &*session.outcome) {
            Some(RadiusEapTlsOutcome::AuthorizationRequired(_)) => Ok(()),
            _ => Err(bad_request("no RADIUS EAP-TLS authorization pending")),
        }
    }

    fn fresh_state(&self) -> QidResult<State> {
        let mut state = [0; size_of::<State>()];
        self.config
            .crypto_provider()
            .secure_random
            .fill(&mut state)
            .map_err(|_| QidError::Internal {
                message: "could not generate RADIUS EAP-TLS State".into(),
            })?;
        if self.sessions.contains_key(&state) || self.tokens.contains_key(&state) {
            return Err(QidError::Internal {
                message: "RADIUS EAP-TLS State collision".into(),
            });
        }
        Ok(state)
    }

    fn remove(&mut self, id: State) {
        // Dropping `Session` drops the `Zeroizing` MSK (zeroized) and the TLS
        // conversation holding handshake secrets.
        if let Some(session) = self.sessions.remove(&id) {
            self.initial.remove(&session.initial);
            self.deadlines.remove(&(session.deadline, id));
            self.completed.remove(&(session.deadline, id));
            for state in [session.outstanding, session.latest.state]
                .into_iter()
                .flatten()
            {
                self.tokens.remove(&state);
            }
        }
    }
}

impl Session {
    fn replay(&self, state: Option<State>, wire: &[u8]) -> QidResult<Arc<RadiusEapTlsOutcome>> {
        if self.latest.state == state && &*self.latest.wire == wire {
            Ok(Arc::clone(&self.outcome))
        } else {
            Err(unknown_state())
        }
    }
}

fn challenge(
    session: State,
    state: State,
    frame: EapFrame,
    reply: RadiusEapTlsReply,
) -> Arc<RadiusEapTlsOutcome> {
    let mut bytes = Vec::with_capacity(frame.length.into());
    bytes.extend([frame.code.as_byte(), frame.identifier]);
    bytes.extend(frame.length.to_be_bytes());
    bytes.push(EapMethod::Tls.as_byte());
    bytes.extend(frame.method_data);
    let mut attributes = vec![(attrs::STATE, state.to_vec())];
    attributes.extend(
        bytes
            .chunks(RADIUS_MAX_ATTRIBUTE_VALUE_LEN)
            .map(|chunk| (attrs::EAP_MESSAGE, chunk.to_vec())),
    );
    Arc::new(RadiusEapTlsOutcome::Challenge(RadiusEapTlsChallenge {
        session,
        attributes,
        reply,
    }))
}

fn bad_request(message: &str) -> QidError {
    QidError::BadRequest {
        message: message.into(),
    }
}
fn unknown_state() -> QidError {
    bad_request("unknown or stale RADIUS EAP-TLS State")
}
