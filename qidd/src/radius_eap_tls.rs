use std::{future::pending, sync::Arc, time::Duration};

use qid_core::{QidResult, config::RealmConfig};
use qid_network::{
    EapCode, RADIUS_MAX_PACKET_LEN, RadiusCode, attrs,
    eap_tls::load_eap_tls_server_config,
    parse_radius_packet,
    radius_eap_tls::{
        MAX_RADIUS_EAP_TLS_FRAME_SIZE, RadiusEapTlsCoordinator, RadiusEapTlsLimits,
        RadiusEapTlsOutcome, RadiusEapTlsReply, encode_eap_tls_mppe_keys,
    },
    server::{
        RadiusAccessAuthorizer, RadiusAccessRequestContext, encode_radius_response,
        handle_radius_access_request_bytes_with_authorizer,
    },
};
use qid_storage::AnyRepository;
use rustls::crypto::SecureRandom;
use tokio::{net::UdpSocket, sync::oneshot, time::sleep_until};

use crate::radius_eap_tls_policy::RadiusEapTlsPolicy;

pub(super) struct RadiusEapTls {
    coordinator: RadiusEapTlsCoordinator,
    policy: RadiusEapTlsPolicy,
    random: &'static dyn SecureRandom,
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
        }))
    }

    pub(super) async fn serve(
        mut self,
        socket: UdpSocket,
        secret: Vec<u8>,
        non_eap: RadiusAccessAuthorizer,
        repo: Arc<AnyRepository>,
        mut shutdown: oneshot::Receiver<()>,
    ) {
        let socket = Arc::new(socket);
        let mut buffer = [0; RADIUS_MAX_PACKET_LEN];
        loop {
            let expiry = self.coordinator.next_expiry();
            let received = tokio::select! {
                biased;
                _ = &mut shutdown => return,
                _ = async { match expiry {
                    Some(deadline) => sleep_until(deadline).await,
                    None => pending().await,
                }} => {
                    self.coordinator.expire();
                    continue;
                }
                received = socket.recv_from(&mut buffer) => received,
            };
            let Ok((size, peer)) = received else { continue };
            let bytes = &buffer[..size];
            let context = RadiusAccessRequestContext { peer };
            // This parse only routes the datagram. Each handler verifies
            // Message-Authenticator itself before consulting policy or State.
            let Ok(packet) = parse_radius_packet(bytes) else {
                continue;
            };
            if packet
                .attributes
                .iter()
                .any(|attr| attr.kind == attrs::EAP_MESSAGE)
            {
                // Coordinator state is `&mut` and stays serialized here with
                // the single `next_expiry` timer above.
                let response = tokio::select! {
                    biased;
                    _ = &mut shutdown => return,
                    response = self.handle_eap(bytes, &secret, context, &repo) => response,
                };
                if let Some(response) = response {
                    let _ = socket.send_to(&response, peer).await;
                }
            } else {
                // Preserve `run_radius_server_with_socket` concurrency: each
                // ordinary request runs in its own task so one slow authorizer
                // or send cannot serialize the shared loop, expiry timer, or EAP.
                let packet = bytes.to_vec();
                let secret = secret.clone();
                let socket = Arc::clone(&socket);
                let non_eap = Arc::clone(&non_eap);
                tokio::spawn(async move {
                    let Ok(response) = handle_radius_access_request_bytes_with_authorizer(
                        &packet,
                        &secret,
                        context,
                        non_eap.as_ref(),
                    ) else {
                        return;
                    };
                    let _ = socket.send_to(&response, peer).await;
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
            SuccessReady(success) => self
                .coordinator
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
                .ok(),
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
