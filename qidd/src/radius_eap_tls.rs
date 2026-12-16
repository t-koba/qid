use std::{future::pending, net::SocketAddr, sync::Arc, time::Duration};

use qid_core::{
    QidError, QidResult,
    config::{RadiusTlsProfile, RadiusUdpDuplicateCacheConfig, RealmConfig},
};
use qid_network::{
    EapCode, RadiusAttribute, RadiusCode, attrs,
    eap_tls::load_eap_tls_server_config,
    parse_radius_packet,
    radius_eap_tls::{
        MAX_RADIUS_EAP_TLS_FRAME_SIZE, RadiusEapTlsCoordinator, RadiusEapTlsLimits,
        RadiusEapTlsOutcome, RadiusEapTlsReply, RadiusEapTlsReplyHeader, encode_eap_tls_mppe_keys,
        encode_eap_tls_mppe_keys_v11,
    },
    radius_tls::{RadiusTlsServerConfig, run_radius_over_tls_server_with_listener},
    radius_udp::{DATAGRAM_BUFFER_LEN, DuplicateRequestKey, RadiusUdpDuplicateCache},
    radius_v11::parse_radius_v11_packet,
    server::{
        AccountingLineSink, RadiusAccessAuthorizer, RadiusAccessRequestContext,
        build_radius_accounting_response, build_radius_coa_response, encode_radius_response,
        encode_radius_v11_response, handle_radius_access_request_bytes_with_authorizer,
        handle_radius_v11_access_request_with_authorizer, preserve_radius_proxy_state,
        radius_accounting_record,
    },
};
use qid_storage::AnyRepository;
use rustls::crypto::SecureRandom;
use tokio::{
    net::{TcpListener, UdpSocket},
    sync::{mpsc, oneshot},
    time::sleep_until,
};
use zeroize::Zeroizing;

use crate::radius_eap_tls_policy::RadiusEapTlsPolicy;

// RFC 9765 §6.1 uses the Error-Cause values from RFC 5176 §3.5.
enum RadiusV11ErrorCause {
    InvalidRequest = 404,
    UnsupportedService = 405,
    ResourcesUnavailable = 506,
}

impl RadiusV11ErrorCause {
    fn for_request_error(error: &QidError) -> Self {
        match error {
            QidError::BadRequest { .. } => Self::InvalidRequest,
            _ => Self::ResourcesUnavailable,
        }
    }
}

pub(super) struct RadSecEapRequest {
    bytes: Vec<u8>,
    legacy_secret: Option<Arc<[u8]>>,
    context: RadiusAccessRequestContext,
    reply: oneshot::Sender<Option<Zeroizing<Vec<u8>>>>,
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn serve_radsec(
    config: RadiusTlsServerConfig,
    listener: TcpListener,
    legacy_secret: Option<Vec<u8>>,
    accounting: bool,
    coa_tls: bool,
    non_eap: RadiusAccessAuthorizer,
    eap: Option<mpsc::Sender<RadSecEapRequest>>,
    accounting_sink: Arc<dyn AccountingLineSink>,
    shutdown: oneshot::Receiver<()>,
) -> QidResult<()> {
    let legacy_secret = match (config.profile, legacy_secret) {
        (RadiusTlsProfile::Rfc6614, Some(secret)) => Some(Arc::<[u8]>::from(secret)),
        (RadiusTlsProfile::RadiusV11, None) => None,
        _ => {
            return Err(QidError::Config {
                message: "only RFC 6614 requires a RADIUS/TLS shared secret".into(),
            });
        }
    };
    run_radius_over_tls_server_with_listener(
        config,
        listener,
        move |context, bytes| {
            let non_eap = non_eap.clone();
            let legacy_secret = legacy_secret.clone();
            let eap = eap.clone();
            let accounting_sink = accounting_sink.clone();
            async move {
                if let Some(secret) = legacy_secret.as_deref()
                    && bytes.len() >= 20
                    && (bytes[0] == 40 || bytes[0] == 43)
                {
                    if coa_tls {
                        return build_radius_coa_response(&bytes, secret).map(Some);
                    }
                    return Ok(None);
                }
                if accounting
                    && let Some(secret) = legacy_secret.as_deref()
                    && bytes.len() >= 20
                    && bytes[0] == 4
                {
                    return build_radius_accounting_response(
                        &bytes,
                        secret,
                        accounting_sink.as_ref(),
                    )
                    .await
                    .map(Some);
                }
                match legacy_secret.as_deref() {
                    Some(secret) if eap.is_none() || !carries_eap(&bytes)? => {
                        handle_radius_access_request_bytes_with_authorizer(
                            &bytes,
                            secret,
                            context,
                            non_eap.as_ref(),
                        )
                        .await
                        .map(Some)
                    }
                    Some(_) => {
                        let unavailable = || QidError::Internal {
                            message: "RADIUS EAP-TLS coordinator stopped".into(),
                        };
                        let eap = eap.ok_or_else(unavailable)?;
                        let (reply, response) = oneshot::channel();
                        eap.send(RadSecEapRequest {
                            bytes,
                            legacy_secret,
                            context,
                            reply,
                        })
                        .await
                        .map_err(|_| unavailable())?;
                        // Hand off the allocation to the TLS writer's zeroizing guard.
                        let response = response.await.map_err(|_| unavailable())?;
                        Ok(response.map(|mut wire| std::mem::take(&mut *wire)))
                    }
                    None => {
                        handle_radius_v11_request(
                            bytes,
                            context,
                            non_eap,
                            eap,
                            accounting,
                            accounting_sink.as_ref(),
                        )
                        .await
                    }
                }
            }
        },
        shutdown,
    )
    .await
}

async fn handle_radius_v11_request(
    bytes: Vec<u8>,
    context: RadiusAccessRequestContext,
    non_eap: RadiusAccessAuthorizer,
    eap: Option<mpsc::Sender<RadSecEapRequest>>,
    accounting_enabled: bool,
    accounting_sink: &dyn AccountingLineSink,
) -> QidResult<Option<Vec<u8>>> {
    use RadiusV11ErrorCause::{InvalidRequest, ResourcesUnavailable, UnsupportedService};

    let packet = match parse_radius_v11_packet(&bytes) {
        Ok(packet) => packet,
        Err(error) => {
            let code = bytes.first().copied().map(RadiusCode::from_byte);
            if matches!(
                code,
                Some(RadiusCode::AccessRequest | RadiusCode::AccountingRequest)
            ) && let Some(token) = radius_v11_token(&bytes)
            {
                tracing::debug!(
                    %error,
                    "unable to parse RADIUS/1.1 request; returning Protocol-Error"
                );
                return radius_v11_protocol_error(token, InvalidRequest).map(Some);
            }
            return Err(error);
        }
    };
    match packet.code {
        RadiusCode::AccountingRequest => {
            if accounting_enabled {
                let record = radius_accounting_record(&packet.attributes);
                if let Err(error) = accounting_sink.record(record.line()).await {
                    tracing::debug!(
                        %error,
                        "RADIUS/1.1 accounting sink rejected the record; returning Protocol-Error"
                    );
                    return radius_v11_protocol_error(packet.token, ResourcesUnavailable).map(Some);
                }
                let mut attributes = Vec::new();
                preserve_radius_proxy_state(&packet.attributes, &mut attributes);
                return encode_radius_v11_response(
                    packet.token,
                    RadiusCode::AccountingResponse,
                    attributes,
                )
                .map(Some);
            }
            return radius_v11_protocol_error(packet.token, UnsupportedService).map(Some);
        }
        RadiusCode::AccessRequest => {}
        RadiusCode::CoARequest | RadiusCode::DisconnectRequest => {
            return radius_v11_protocol_error(packet.token, UnsupportedService).map(Some);
        }
        _ => return Ok(None),
    }

    let token = packet.token;
    if has_eap(&packet.attributes)
        && let Some(eap) = eap
    {
        let (reply, response) = oneshot::channel();
        if eap
            .send(RadSecEapRequest {
                bytes,
                legacy_secret: None,
                context,
                reply,
            })
            .await
            .is_err()
        {
            return radius_v11_protocol_error(token, ResourcesUnavailable).map(Some);
        }
        return match response.await {
            Ok(Some(mut wire)) => Ok(Some(std::mem::take(&mut *wire))),
            Ok(None) | Err(_) => {
                tracing::debug!(
                    "RADIUS/1.1 EAP coordinator could not process Access-Request; returning Protocol-Error"
                );
                radius_v11_protocol_error(token, ResourcesUnavailable).map(Some)
            }
        };
    }

    match handle_radius_v11_access_request_with_authorizer(packet, context, non_eap.as_ref()).await
    {
        Ok(response) => Ok(Some(response)),
        Err(error) => {
            tracing::debug!(
                %error,
                "unable to process RADIUS/1.1 Access-Request; returning Protocol-Error"
            );
            radius_v11_protocol_error(token, RadiusV11ErrorCause::for_request_error(&error))
                .map(Some)
        }
    }
}

fn radius_v11_token(bytes: &[u8]) -> Option<[u8; 4]> {
    bytes.get(4..8)?.try_into().ok()
}

fn radius_v11_protocol_error(token: [u8; 4], cause: RadiusV11ErrorCause) -> QidResult<Vec<u8>> {
    encode_radius_v11_response(
        token,
        RadiusCode::ProtocolError,
        vec![(attrs::ERROR_CAUSE, (cause as u32).to_be_bytes().to_vec())],
    )
}

// Routing only. The legacy access handlers verify Message-Authenticator before
// consulting policy or State.
fn carries_eap(bytes: &[u8]) -> QidResult<bool> {
    Ok(has_eap(&parse_radius_packet(bytes)?.attributes))
}

fn has_eap(attributes: &[qid_network::RadiusAttribute<'_>]) -> bool {
    attributes
        .iter()
        .any(|attr| attr.kind == attrs::EAP_MESSAGE)
}

enum Incoming<'a> {
    Udp(
        &'a Arc<UdpSocket>,
        &'a Arc<RadiusUdpDuplicateCache>,
        &'a Arc<[u8]>,
        std::io::Result<(usize, SocketAddr)>,
    ),
    RadSec(Option<RadSecEapRequest>),
}

pub(super) struct RadiusEapTls {
    coordinator: RadiusEapTlsCoordinator,
    policy: RadiusEapTlsPolicy,
    random: &'static dyn SecureRandom,
    udp_cache_config: RadiusUdpDuplicateCacheConfig,
}

impl RadiusEapTls {
    pub(super) fn new(realm: &RealmConfig) -> QidResult<Option<Self>> {
        let config = &realm.protocols.network_aaa;
        let Some(tls) = load_eap_tls_server_config(config, &realm.id)? else {
            return Ok(None);
        };
        let limits = config.eap_tls_session_limits;
        let random = tls.crypto_provider().secure_random;
        Ok(Some(Self {
            coordinator: RadiusEapTlsCoordinator::new(
                Arc::new(tls),
                RadiusEapTlsLimits {
                    max_sessions: limits.max_sessions,
                    session_ttl: Duration::from_secs(limits.session_ttl_seconds),
                    max_tls_input_len: limits.max_tls_input_bytes,
                    max_tls_output_len: limits.max_tls_output_bytes,
                    max_eap_frame_size: MAX_RADIUS_EAP_TLS_FRAME_SIZE,
                },
            )?,
            policy: RadiusEapTlsPolicy::new(realm)?,
            random,
            udp_cache_config: config.radius_udp_duplicate_cache,
        }))
    }

    pub(super) async fn serve(
        mut self,
        udp: Option<(UdpSocket, Vec<u8>)>,
        non_eap: RadiusAccessAuthorizer,
        repo: Arc<AnyRepository>,
        mut radsec: Option<mpsc::Receiver<RadSecEapRequest>>,
        mut shutdown: oneshot::Receiver<()>,
    ) {
        let mut socket = if let Some((socket, secret)) = udp {
            match RadiusUdpDuplicateCache::new(self.udp_cache_config) {
                Ok(cache) => Some((Arc::new(socket), Arc::new(cache), Arc::<[u8]>::from(secret))),
                Err(error) => {
                    tracing::error!(%error, "invalid RADIUS UDP duplicate response cache configuration");
                    return;
                }
            }
        } else {
            None
        };
        let mut buffer = vec![
            0;
            if socket.is_some() {
                DATAGRAM_BUFFER_LEN
            } else {
                0
            }
        ];
        let mut handlers = tokio::task::JoinSet::new();
        let mut draining = false;
        loop {
            let expiry = self.coordinator.next_expiry();
            let incoming = tokio::select! {
                biased;
                _ = &mut shutdown, if !draining => {
                    // RadSec owns all senders. Keep serving admitted requests
                    // until its connections drain and the channel closes.
                    if radsec.is_none() { break; }
                    draining = true;
                    socket = None;
                    continue;
                }
                _ = handlers.join_next(), if !handlers.is_empty() => continue,
                _ = async { match expiry {
                    Some(deadline) => sleep_until(deadline).await,
                    None => pending().await,
                }} => {
                    self.coordinator.expire();
                    continue;
                }
                incoming = async {
                    let recv_udp = async {
                        match &socket {
                            Some((socket, cache, secret)) => Incoming::Udp(socket, cache, secret, socket.recv_from(&mut buffer).await),
                            None => pending().await,
                        }
                    };
                    if let Some(radsec) = &mut radsec {
                        tokio::select! {
                            request = radsec.recv() => Incoming::RadSec(request),
                            received = recv_udp => received,
                        }
                    } else {
                        recv_udp.await
                    }
                } => incoming,
            };
            let (socket, cache, secret, size, peer) = match incoming {
                Incoming::RadSec(Some(request)) => {
                    if !request.reply.is_closed() {
                        let response = self
                            .handle_eap(
                                &request.bytes,
                                request.legacy_secret.as_deref(),
                                request.context,
                                &repo,
                            )
                            .await;
                        let _ = request.reply.send(response.map(Zeroizing::new));
                    }
                    continue;
                }
                Incoming::RadSec(None) => {
                    if socket.is_none() {
                        break;
                    }
                    radsec = None;
                    continue;
                }
                Incoming::Udp(socket, cache, secret, Ok((size, peer))) if size < buffer.len() => {
                    (socket, cache, secret, size, peer)
                }
                Incoming::Udp(..) => continue,
            };
            let bytes = &buffer[..size];
            let key = DuplicateRequestKey::new(peer, bytes);
            if let Some(response) = cache.get(&key) {
                let socket = Arc::clone(socket);
                handlers.spawn(async move {
                    let _ = socket.send_to(&response, peer).await;
                });
                continue;
            }
            let context = RadiusAccessRequestContext::Udp(peer);
            let Ok(is_eap) = carries_eap(bytes) else {
                continue;
            };
            if is_eap {
                // Coordinator state is `&mut` and stays serialized here with
                // the single `next_expiry` timer above.
                let response = self.handle_eap(bytes, Some(secret), context, &repo).await;
                if let Some(response) = response {
                    let response = cache.insert(key, response);
                    let _ = socket.send_to(&response, peer).await;
                }
            } else {
                // Preserve `run_radius_server_with_socket` concurrency: each
                // ordinary request runs in its own task so one slow authorizer
                // or send cannot serialize the shared loop, expiry timer, or EAP.
                let packet = bytes.to_vec();
                let secret = secret.clone();
                let socket = Arc::clone(socket);
                let non_eap = Arc::clone(&non_eap);
                let cache = Arc::clone(cache);
                handlers.spawn(async move {
                    if let Ok(response) = cache
                        .get_or_insert_with(
                            key,
                            handle_radius_access_request_bytes_with_authorizer(
                                &packet,
                                &secret,
                                context,
                                non_eap.as_ref(),
                            ),
                        )
                        .await
                    {
                        let _ = socket.send_to(&response, peer).await;
                    }
                });
            }
        }
        while handlers.join_next().await.is_some() {}
    }

    async fn handle_eap(
        &mut self,
        bytes: &[u8],
        legacy_secret: Option<&[u8]>,
        context: RadiusAccessRequestContext,
        repo: &AnyRepository,
    ) -> Option<Vec<u8>> {
        use RadiusEapTlsOutcome::{AuthorizationRequired, Challenge, SuccessReady};
        use RadiusV11ErrorCause::ResourcesUnavailable;

        let request_attributes = if legacy_secret.is_some() {
            parse_radius_packet(bytes).map(|packet| packet.attributes)
        } else {
            parse_radius_v11_packet(bytes).map(|packet| packet.attributes)
        }
        .unwrap_or_default();
        let protocol_error =
            |cause| radius_v11_protocol_error(radius_v11_token(bytes)?, cause).ok();
        let result = match legacy_secret {
            Some(secret) => self
                .coordinator
                .handle_access_request_bytes(bytes, secret, context),
            None => self
                .coordinator
                .handle_v11_access_request_bytes(bytes, context),
        };
        let mut outcome = match result {
            Ok(outcome) => outcome,
            Err(error)
                if legacy_secret.is_none()
                    && !matches!(error.error(), QidError::Unauthorized { .. }) =>
            {
                tracing::debug!(%error, "unable to process RADIUS/1.1 EAP request");
                return protocol_error(RadiusV11ErrorCause::for_request_error(error.error()));
            }
            Err(error) => return reject(error.reply()?, legacy_secret, &request_attributes),
        };
        if let AuthorizationRequired(authorization) = &*outcome {
            match self.policy.authorize(repo, authorization).await {
                Ok(Some(_)) => {}
                Err(error) if legacy_secret.is_none() => {
                    tracing::debug!(%error, "unable to authorize RADIUS/1.1 EAP request");
                    self.coordinator.discard_outcome(&outcome);
                    return protocol_error(ResourcesUnavailable);
                }
                _ => return self.reject_outcome(&outcome, legacy_secret, &request_attributes),
            }
            outcome = match self.coordinator.begin_success(authorization) {
                Ok(outcome) => outcome,
                Err(error) if legacy_secret.is_none() => {
                    tracing::debug!(%error, "unable to complete RADIUS/1.1 EAP authorization");
                    self.coordinator.discard_outcome(&outcome);
                    return protocol_error(ResourcesUnavailable);
                }
                Err(_) => return self.reject_outcome(&outcome, legacy_secret, &request_attributes),
            };
        }
        let encoded = match &*outcome {
            Challenge(challenge) => encode_eap_reply(
                outcome.reply(),
                legacy_secret,
                RadiusCode::AccessChallenge,
                challenge.attributes().to_vec(),
                &request_attributes,
            )
            .ok(),
            SuccessReady(success) => {
                // RADIUS/1.1 key encoding is deterministic; legacy TLS needs
                // to replay the original salts and ciphertext.
                let cache = legacy_secret.is_some()
                    && matches!(context, RadiusAccessRequestContext::Tls { .. });
                if cache
                    && let Some(response) =
                        self.coordinator.cached_radsec_success_response(&outcome)
                {
                    return Some(response.to_vec());
                }
                self.coordinator
                    .export_msk(success)
                    .and_then(|msk| {
                        let reply = success.reply();
                        let keys = match (reply.header, legacy_secret) {
                            (
                                RadiusEapTlsReplyHeader::Legacy {
                                    request_authenticator,
                                    ..
                                },
                                Some(secret),
                            ) => encode_eap_tls_mppe_keys(
                                &msk,
                                secret,
                                &request_authenticator,
                                self.random,
                            )?,
                            (RadiusEapTlsReplyHeader::V11 { .. }, None) => {
                                encode_eap_tls_mppe_keys_v11(&msk)
                            }
                            _ => return Err(reply_profile_mismatch()),
                        };
                        encode_terminal(reply, legacy_secret, Some(keys), &request_attributes)
                    })
                    .and_then(|response| {
                        if cache {
                            self.coordinator
                                .cache_radsec_success_response(&outcome, response)
                        } else {
                            Ok(response)
                        }
                    })
                    .ok()
            }
            AuthorizationRequired(_) => None,
        };
        encoded.or_else(|| {
            if legacy_secret.is_some() {
                self.reject_outcome(&outcome, legacy_secret, &request_attributes)
            } else {
                self.coordinator.discard_outcome(&outcome);
                protocol_error(ResourcesUnavailable)
            }
        })
    }

    fn reject_outcome(
        &mut self,
        outcome: &Arc<RadiusEapTlsOutcome>,
        legacy_secret: Option<&[u8]>,
        request_attributes: &[RadiusAttribute<'_>],
    ) -> Option<Vec<u8>> {
        self.coordinator.discard_outcome(outcome);
        reject(outcome.reply(), legacy_secret, request_attributes)
    }
}

fn reject(
    reply: &RadiusEapTlsReply,
    legacy_secret: Option<&[u8]>,
    request_attributes: &[RadiusAttribute<'_>],
) -> Option<Vec<u8>> {
    encode_terminal(reply, legacy_secret, None, request_attributes).ok()
}

fn encode_terminal(
    reply: &RadiusEapTlsReply,
    legacy_secret: Option<&[u8]>,
    keys: Option<[(u8, Vec<u8>); 2]>,
    request_attributes: &[RadiusAttribute<'_>],
) -> QidResult<Vec<u8>> {
    let (radius, eap) = if keys.is_some() {
        (RadiusCode::AccessAccept, EapCode::Success)
    } else {
        (RadiusCode::AccessReject, EapCode::Failure)
    };
    let mut attributes = vec![(
        attrs::EAP_MESSAGE,
        vec![eap.as_byte(), reply.eap_identifier, 0, 4],
    )];
    if let Some(keys) = keys {
        attributes.extend(keys);
    }
    encode_eap_reply(reply, legacy_secret, radius, attributes, request_attributes)
}

fn encode_eap_reply(
    reply: &RadiusEapTlsReply,
    legacy_secret: Option<&[u8]>,
    code: RadiusCode,
    mut attributes: Vec<(u8, Vec<u8>)>,
    request_attributes: &[RadiusAttribute<'_>],
) -> QidResult<Vec<u8>> {
    preserve_radius_proxy_state(request_attributes, &mut attributes);
    match (reply.header, legacy_secret) {
        (
            RadiusEapTlsReplyHeader::Legacy {
                identifier,
                request_authenticator,
            },
            Some(secret),
        ) => encode_radius_response(identifier, &request_authenticator, code, attributes, secret),
        (RadiusEapTlsReplyHeader::V11 { token }, None) => {
            encode_radius_v11_response(token, code, attributes)
        }
        _ => Err(reply_profile_mismatch()),
    }
}

fn reply_profile_mismatch() -> QidError {
    QidError::Internal {
        message: "EAP-TLS reply does not match RADIUS profile".into(),
    }
}

#[cfg(test)]
mod tests;
