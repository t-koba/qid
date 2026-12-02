use std::{future::pending, net::SocketAddr, sync::Arc, time::Duration};

use qid_core::{
    QidError, QidResult,
    config::{RadiusUdpDuplicateCacheConfig, RealmConfig},
};
use qid_network::{
    EapCode, RadiusCode, attrs,
    eap_tls::load_eap_tls_server_config,
    parse_radius_packet,
    radius_eap_tls::{
        MAX_RADIUS_EAP_TLS_FRAME_SIZE, RadiusEapTlsCoordinator, RadiusEapTlsLimits,
        RadiusEapTlsOutcome, RadiusEapTlsReply, encode_eap_tls_mppe_keys,
    },
    radius_tls::{RadiusTlsServerConfig, run_radius_over_tls_server_with_listener},
    radius_udp::{DATAGRAM_BUFFER_LEN, DuplicateRequestKey, RadiusUdpDuplicateCache},
    server::{
        RadiusAccessAuthorizer, RadiusAccessRequestContext, encode_radius_response,
        handle_radius_access_request_bytes_with_authorizer,
    },
};
use qid_storage::AnyRepository;
use rustls::crypto::SecureRandom;
use tokio::{
    net::{TcpListener, UdpSocket},
    sync::{mpsc, oneshot},
    time::sleep_until,
};

use crate::radius_eap_tls_policy::RadiusEapTlsPolicy;

pub(super) struct RadSecEapRequest {
    bytes: Vec<u8>,
    context: RadiusAccessRequestContext,
    reply: oneshot::Sender<Option<Vec<u8>>>,
}

pub(super) async fn serve_radsec(
    config: RadiusTlsServerConfig,
    listener: TcpListener,
    secret: Vec<u8>,
    non_eap: RadiusAccessAuthorizer,
    eap: Option<mpsc::Sender<RadSecEapRequest>>,
    shutdown: oneshot::Receiver<()>,
) -> QidResult<()> {
    let secret: Arc<[u8]> = secret.into();
    run_radius_over_tls_server_with_listener(
        config,
        listener,
        move |context, bytes| {
            let non_eap = non_eap.clone();
            let secret = secret.clone();
            let eap = eap.clone();
            async move {
                if let Some(eap) = eap
                    && carries_eap(&bytes)?
                {
                    let (reply, response) = oneshot::channel();
                    let unavailable = || QidError::Internal {
                        message: "RADIUS EAP-TLS coordinator stopped".into(),
                    };
                    eap.send(RadSecEapRequest {
                        bytes,
                        context,
                        reply,
                    })
                    .await
                    .map_err(|_| unavailable())?;
                    return response.await.map_err(|_| unavailable());
                }
                handle_radius_access_request_bytes_with_authorizer(
                    &bytes,
                    &secret,
                    context,
                    non_eap.as_ref(),
                )
                .map(Some)
            }
        },
        shutdown,
    )
    .await
}

// Routing only. Each access handler verifies Message-Authenticator before
// consulting policy or State.
fn carries_eap(bytes: &[u8]) -> QidResult<bool> {
    Ok(parse_radius_packet(bytes)?
        .attributes
        .iter()
        .any(|attr| attr.kind == attrs::EAP_MESSAGE))
}

enum Incoming<'a> {
    Udp(
        &'a Arc<UdpSocket>,
        &'a Arc<RadiusUdpDuplicateCache>,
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
        socket: Option<UdpSocket>,
        secret: Vec<u8>,
        non_eap: RadiusAccessAuthorizer,
        repo: Arc<AnyRepository>,
        mut radsec: Option<mpsc::Receiver<RadSecEapRequest>>,
        mut shutdown: oneshot::Receiver<()>,
    ) {
        let socket = if let Some(socket) = socket {
            match RadiusUdpDuplicateCache::new(self.udp_cache_config) {
                Ok(cache) => Some((Arc::new(socket), Arc::new(cache))),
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
        loop {
            let expiry = self.coordinator.next_expiry();
            let incoming = tokio::select! {
                biased;
                _ = &mut shutdown => return,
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
                            Some((socket, cache)) => Incoming::Udp(socket, cache, socket.recv_from(&mut buffer).await),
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
            let (socket, cache, size, peer) = match incoming {
                Incoming::RadSec(Some(request)) => {
                    if !request.reply.is_closed() {
                        let response = tokio::select! {
                            biased;
                            _ = &mut shutdown => return,
                            response = self.handle_eap(&request.bytes, &secret, request.context, &repo) => response,
                        };
                        let _ = request.reply.send(response);
                    }
                    continue;
                }
                Incoming::RadSec(None) => {
                    if socket.is_none() {
                        return;
                    }
                    radsec = None;
                    continue;
                }
                Incoming::Udp(socket, cache, Ok((size, peer))) if size < buffer.len() => {
                    (socket, cache, size, peer)
                }
                Incoming::Udp(..) => continue,
            };
            let bytes = &buffer[..size];
            let key = DuplicateRequestKey::new(peer, bytes);
            if let Some(response) = cache.get(&key) {
                let socket = Arc::clone(socket);
                tokio::spawn(async move {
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
                let response = tokio::select! {
                    biased;
                    _ = &mut shutdown => return,
                    response = self.handle_eap(bytes, &secret, context, &repo) => response,
                };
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
                tokio::spawn(async move {
                    if let Ok(response) = cache.get_or_insert_with(key, || {
                        handle_radius_access_request_bytes_with_authorizer(
                            &packet,
                            &secret,
                            context,
                            non_eap.as_ref(),
                        )
                    }) {
                        let _ = socket.send_to(&response, peer).await;
                    }
                });
            }
        }
    }

    async fn handle_eap(
        &mut self,
        bytes: &[u8],
        secret: &[u8],
        context: RadiusAccessRequestContext,
        repo: &AnyRepository,
    ) -> Option<Vec<u8>> {
        use RadiusEapTlsOutcome::{AuthorizationRequired, Challenge, SuccessReady};

        let mut outcome = match self
            .coordinator
            .handle_access_request_bytes(bytes, secret, context)
        {
            Ok(outcome) => outcome,
            Err(error) => return reject(error.reply()?, secret),
        };
        if let AuthorizationRequired(authorization) = &*outcome {
            if !matches!(
                self.policy.authorize(repo, authorization).await,
                Ok(Some(_))
            ) {
                return self.reject_outcome(&outcome, secret);
            }
            outcome = match self.coordinator.begin_success(authorization) {
                Ok(outcome) => outcome,
                Err(_) => return self.reject_outcome(&outcome, secret),
            };
        }
        let encoded = match &*outcome {
            Challenge(challenge) => challenge.encode(secret).ok(),
            SuccessReady(success) => {
                let radsec = matches!(context, RadiusAccessRequestContext::Tls { .. });
                if radsec
                    && let Some(response) =
                        self.coordinator.cached_radsec_success_response(&outcome)
                {
                    return Some(response.to_vec());
                }
                self.coordinator
                    .export_msk(success)
                    .and_then(|msk| {
                        let reply = success.reply();
                        let keys = encode_eap_tls_mppe_keys(
                            &msk,
                            secret,
                            &reply.request_authenticator,
                            self.random,
                        )?;
                        encode_terminal(reply, secret, Some(keys))
                    })
                    .and_then(|response| {
                        if radsec {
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
        encoded.or_else(|| self.reject_outcome(&outcome, secret))
    }

    fn reject_outcome(
        &mut self,
        outcome: &Arc<RadiusEapTlsOutcome>,
        secret: &[u8],
    ) -> Option<Vec<u8>> {
        self.coordinator.discard_outcome(outcome);
        reject(outcome.reply(), secret)
    }
}

fn reject(reply: &RadiusEapTlsReply, secret: &[u8]) -> Option<Vec<u8>> {
    encode_terminal(reply, secret, None).ok()
}

fn encode_terminal(
    reply: &RadiusEapTlsReply,
    secret: &[u8],
    keys: Option<[(u8, Vec<u8>); 2]>,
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
    encode_radius_response(
        reply.radius_identifier,
        &reply.request_authenticator,
        radius,
        attributes,
        secret,
    )
}

#[cfg(test)]
mod tests;
