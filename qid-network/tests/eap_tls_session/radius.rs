use super::{LIMIT, TestResult, client_flight, configs, connect, receive};
use std::{
    net::{Ipv4Addr, SocketAddr},
    sync::Arc,
    time::Duration,
};

use hmac::{Hmac, Mac};
use md5::{Digest, Md5};
use qid_core::error::QidError;
use qid_network::{
    EapCode, EapFrame, EapMethod, RadiusAttribute, RadiusCode, RadiusPacket, attrs,
    eap_tls::{EapTlsPacket, EapTlsReassembler, EapTlsReassembly, fragment_message},
    encode_radius_packet, parse_eap_frame, parse_radius_packet,
    radius_eap_tls::{RadiusEapTlsCoordinator, RadiusEapTlsLimits, RadiusEapTlsOutcome},
    server::{RadiusAccessDecision, RadiusAccessRequestContext},
};
use rustls::version::{TLS12, TLS13};
use rustls::{ClientConnection, SupportedProtocolVersion};
use zeroize::Zeroizing;

const SECRET: &[u8] = b"synthetic test secret";
const TTL: Duration = Duration::from_secs(30);
const IDENTITY: &[u8] = &[2, 254, 0, 5, 1];
const ENDPOINT: SocketAddr = SocketAddr::new(std::net::IpAddr::V4(Ipv4Addr::LOCALHOST), 18120);
const PEER: RadiusAccessRequestContext = RadiusAccessRequestContext::Udp(ENDPOINT);

fn legacy_header(reply: &qid_network::radius_eap_tls::RadiusEapTlsReply) -> (u8, [u8; 16]) {
    use qid_network::radius_eap_tls::RadiusEapTlsReplyHeader::Legacy;
    let Legacy {
        identifier,
        request_authenticator,
    } = reply.header
    else {
        panic!("expected a legacy RADIUS reply");
    };
    (identifier, request_authenticator)
}

fn limits(frame: usize) -> RadiusEapTlsLimits {
    RadiusEapTlsLimits {
        max_sessions: 1,
        session_ttl: TTL,
        max_tls_input_len: LIMIT,
        max_tls_output_len: LIMIT,
        max_eap_frame_size: frame,
    }
}

fn message_authenticator(bytes: &[u8]) -> TestResult<[u8; 16]> {
    let mut mac = Hmac::<Md5>::new_from_slice(SECRET)?;
    mac.update(bytes);
    Ok(mac.finalize().into_bytes().into())
}

fn signed(id: u8, eap: &[u8], states: &[&[u8]]) -> TestResult<Vec<u8>> {
    let mut attributes: Vec<_> = states
        .iter()
        .map(|value| RadiusAttribute {
            kind: attrs::STATE,
            value,
        })
        .collect();
    attributes.extend(eap.chunks(253).map(|value| RadiusAttribute {
        kind: attrs::EAP_MESSAGE,
        value,
    }));
    attributes.push(RadiusAttribute {
        kind: attrs::MESSAGE_AUTHENTICATOR,
        value: &[0; 16],
    });
    let mut bytes = encode_radius_packet(&RadiusPacket {
        code: RadiusCode::AccessRequest,
        identifier: id,
        authenticator: [id; 16],
        attributes,
    });
    let ma = message_authenticator(&bytes)?;
    let offset = bytes.len() - 16;
    bytes[offset..].copy_from_slice(&ma);
    Ok(bytes)
}

fn eap_response(packet: EapTlsPacket<'_>, id: u8, limit: usize) -> TestResult<Vec<u8>> {
    let frame = packet.encode(EapCode::Response, id, limit)?;
    let mut eap = vec![2, id];
    eap.extend(frame.length.to_be_bytes());
    eap.push(EapMethod::Tls.as_byte());
    eap.extend(frame.method_data);
    Ok(eap)
}

fn decode_challenge(
    outcome: &RadiusEapTlsOutcome,
    request: &[u8],
) -> TestResult<([u8; 32], EapFrame)> {
    let RadiusEapTlsOutcome::Challenge(challenge) = outcome else {
        return Err("expected Access-Challenge".into());
    };
    let wire = challenge.encode(SECRET)?;
    let packet = parse_radius_packet(&wire)?;
    assert_eq!(packet.code, RadiusCode::AccessChallenge);
    assert_eq!(packet.identifier, request[1]);
    let RadiusAccessDecision::Challenge { attributes } = challenge.decision() else {
        return Err("expected challenge decision".into());
    };
    let (ma, encoded) = packet
        .attributes
        .split_first()
        .ok_or("missing response MA")?;
    assert_eq!(ma.kind, attrs::MESSAGE_AUTHENTICATOR);
    assert!(
        encoded.iter().map(|a| (a.kind, a.value)).eq(attributes
            .iter()
            .map(|(kind, bytes)| (*kind, bytes.as_slice())))
    );
    let mut to_sign = wire.clone();
    to_sign[4..20].copy_from_slice(&request[4..20]);
    let mut response_hash = Md5::new();
    response_hash.update(&to_sign);
    response_hash.update(SECRET);
    assert_eq!(
        packet.authenticator,
        <[u8; 16]>::from(response_hash.finalize())
    );
    let offset = 22;
    to_sign[offset..offset + 16].fill(0);
    assert_eq!(ma.value, message_authenticator(&to_sign)?);
    let (state, eap) = encoded.split_first().ok_or("missing State")?;
    assert_eq!(state.kind, attrs::STATE);
    assert!(
        eap.iter()
            .all(|a| a.kind == attrs::EAP_MESSAGE && !a.value.is_empty())
    );
    let frame = parse_eap_frame(
        &eap.iter()
            .flat_map(|a| a.value.iter().copied())
            .collect::<Vec<_>>(),
    )?;
    assert_eq!(frame.code, EapCode::Request);
    assert_eq!(frame.method, Some(EapMethod::Tls));
    Ok((state.value.try_into()?, frame))
}

fn replay(
    server: &mut RadiusEapTlsCoordinator,
    request: &[u8],
    first: &Arc<RadiusEapTlsOutcome>,
) -> TestResult {
    let duplicate = server.handle_access_request_bytes(request, SECRET, PEER)?;
    assert!(Arc::ptr_eq(first, &duplicate));
    if let (RadiusEapTlsOutcome::Challenge(a), RadiusEapTlsOutcome::Challenge(b)) =
        (&**first, &*duplicate)
    {
        assert_eq!(a.encode(SECRET)?, b.encode(SECRET)?);
    }
    Ok(())
}

#[test]
fn signed_tls_conversation_replays_only_current_requests_and_requires_external_authorization()
-> TestResult {
    const FRAME: usize = 300;
    for version in [&TLS12, &TLS13] {
        let (client, server, cert) = configs(version, true, false)?;
        let mut client = connect(&Arc::new(client))?;
        let mut server = RadiusEapTlsCoordinator::new(Arc::new(server), limits(FRAME))?;
        let initial = signed(0, IDENTITY, &[])?;
        let mut latest = initial.clone();
        let mut outcome = server.handle_access_request_bytes(&latest, SECRET, PEER)?;
        let mut client_tls = client_flight(&mut client)?;
        let mut sent = 0;
        let mut incoming = EapTlsReassembler::new(LIMIT, FRAME);
        let mut authorized = false;
        let mut fragmented_attribute = false;
        let mut prior_state = None;
        let mut prior_eap_id = IDENTITY[1];
        for _ in 0..64 {
            replay(&mut server, &latest, &outcome)?;
            match &*outcome {
                RadiusEapTlsOutcome::Challenge(_) => {
                    let (state, frame) = decode_challenge(&outcome, &latest)?;
                    assert_ne!(Some(state), prior_state);
                    assert_eq!(frame.identifier, prior_eap_id.wrapping_add(1));
                    let response = match incoming.push(&frame)? {
                        EapTlsReassembly::NeedAck => EapTlsPacket::Ack,
                        EapTlsReassembly::Message(data) => {
                            receive(&mut client, &data)?;
                            client_tls = client_flight(&mut client)?;
                            sent = 0;
                            if authorized {
                                let mut byte = [1];
                                assert_eq!(
                                    std::io::Read::read(&mut client.reader(), &mut byte)?,
                                    1
                                );
                                assert_eq!(byte, [0]);
                            }
                            next_client_packet(&client_tls, &mut sent, FRAME)?
                        }
                        EapTlsReassembly::Ack | EapTlsReassembly::Start => {
                            next_client_packet(&client_tls, &mut sent, FRAME)?
                        }
                    };
                    fragmented_attribute |= frame.length > 253;
                    let eap = eap_response(response, frame.identifier, FRAME)?;
                    let request = signed(latest[1].wrapping_add(1), &eap, &[&state])?;
                    outcome = server.handle_access_request_bytes(&request, SECRET, PEER)?;
                    // Neither the previous request (including the Identity) nor
                    // a repackaging of the latest EAP response is a retransmission.
                    assert!(
                        server
                            .handle_access_request_bytes(&latest, SECRET, PEER)
                            .is_err()
                    );
                    let repacked = signed(request[1].wrapping_add(1), &eap, &[&state])?;
                    assert!(
                        server
                            .handle_access_request_bytes(&repacked, SECRET, PEER)
                            .is_err()
                    );
                    latest = request;
                    prior_state = Some(state);
                    prior_eap_id = frame.identifier;
                }
                RadiusEapTlsOutcome::AuthorizationRequired(authorization) => {
                    assert!(!authorized);
                    let request = parse_radius_packet(&latest)?;
                    let reply = authorization.reply();
                    assert_eq!(
                        legacy_header(reply),
                        (request.identifier, request.authenticator)
                    );
                    assert_eq!(reply.eap_identifier, prior_eap_id);
                    assert_eq!(
                        authorization.peer_certificate_chain(),
                        &[cert.as_ref().ok_or("missing fixture cert")?.der().clone()]
                    );
                    assert_eq!(authorization.protocol_version(), version.version);
                    let next = server.begin_success(authorization)?;
                    assert!(server.begin_success(authorization).is_err());
                    assert_eq!(
                        matches!(&*next, RadiusEapTlsOutcome::Challenge(_)),
                        version == &TLS13
                    );
                    authorized = true;
                    outcome = next;
                }
                RadiusEapTlsOutcome::SuccessReady(success) => {
                    assert!(authorized && fragmented_attribute);
                    let reply = success.reply();
                    assert_eq!(legacy_header(reply), (latest[1], [latest[1]; 16]));
                    assert_eq!(reply.eap_identifier, prior_eap_id);
                    assert_eq!(success.protocol_version(), version.version);
                    // MSK is available only after method success and matches the peer.
                    let msk = server.export_msk(success)?;
                    assert_eq!(msk.as_slice(), expected_msk(&client, version)?.as_slice());
                    // The cached duplicate outcome remains reproducible and exports the same MSK.
                    let duplicate = server.handle_access_request_bytes(&latest, SECRET, PEER)?;
                    assert!(Arc::ptr_eq(&outcome, &duplicate));
                    if let RadiusEapTlsOutcome::SuccessReady(duplicate_success) = &*duplicate {
                        assert_eq!(
                            server.export_msk(duplicate_success)?.as_slice(),
                            msk.as_slice()
                        );
                    } else {
                        return Err("expected cached SuccessReady".into());
                    }
                    assert!(
                        server
                            .handle_access_request_bytes(&initial, SECRET, PEER)
                            .is_err()
                    );
                    // Success frees the only TLS slot but still replays its outcome.
                    server.handle_access_request_bytes(
                        &signed(99, IDENTITY, &[])?,
                        SECRET,
                        PEER,
                    )?;
                    replay(&mut server, &latest, &outcome)?;
                    break;
                }
            }
        }
        assert!(matches!(&*outcome, RadiusEapTlsOutcome::SuccessReady(_)));
    }
    Ok(())
}

fn expected_msk(
    client: &ClientConnection,
    version: &'static SupportedProtocolVersion,
) -> TestResult<Zeroizing<[u8; 64]>> {
    let (label, context): (&[u8], Option<&[u8]>) = if version.version == TLS12.version {
        (b"client EAP encryption", None)
    } else {
        (b"EXPORTER_EAP_TLS_Key_Material", Some(&[13]))
    };
    let mut material = Zeroizing::new([0u8; 128]);
    client.export_keying_material(&mut material[..], label, context)?;
    let mut msk = Zeroizing::new([0u8; 64]);
    msk.copy_from_slice(&material[..64]);
    Ok(msk)
}

fn next_client_packet<'a>(
    tls: &'a [u8],
    sent: &mut usize,
    frame: usize,
) -> TestResult<EapTlsPacket<'a>> {
    if tls.is_empty() {
        return Ok(EapTlsPacket::Ack);
    }
    let packet = fragment_message(tls, LIMIT, frame)?
        .nth(*sent)
        .ok_or("unexpected request for more peer data")?;
    *sent += 1;
    Ok(packet)
}

#[tokio::test(start_paused = true)]
async fn validates_peer_state_and_frames_before_advancing_and_ma_before_store_access() -> TestResult
{
    const FRAME: usize = 40;
    let (client, config, _) = configs(&TLS13, true, false)?;
    let config = Arc::new(config);
    for invalid in [
        RadiusEapTlsLimits {
            max_sessions: 0,
            ..limits(FRAME)
        },
        RadiusEapTlsLimits {
            session_ttl: Duration::ZERO,
            ..limits(FRAME)
        },
    ] {
        assert!(RadiusEapTlsCoordinator::new(Arc::clone(&config), invalid).is_err());
    }
    let mut server = RadiusEapTlsCoordinator::new(config, limits(FRAME))?;
    let initial = signed(0, IDENTITY, &[])?;
    let other = signed(1, IDENTITY, &[])?;
    let mut bad_ma = other.clone();
    *bad_ma.last_mut().ok_or("missing MA")? ^= 1;
    assert!(matches!(
        server.handle_access_request_bytes(&bad_ma, SECRET, PEER),
        Err(error) if matches!(error.error(), QidError::Unauthorized { .. })
    ));
    assert!(
        server
            .handle_access_request_bytes(&signed(2, &[1, 254, 0, 5, 1], &[])?, SECRET, PEER)
            .is_err()
    );
    assert!(
        server
            .handle_access_request_bytes(&signed(2, IDENTITY, &[&[7; 32]])?, SECRET, PEER)
            .is_err()
    );
    let start = server.handle_access_request_bytes(&initial, SECRET, PEER)?;
    replay(&mut server, &initial, &start)?;
    assert!(
        server
            .handle_access_request_bytes(&other, SECRET, PEER)
            .is_err()
    );
    let (state, request) = decode_challenge(&start, &initial)?;
    assert_eq!(EapTlsPacket::parse(&request, FRAME)?, EapTlsPacket::Start);
    let hello = client_flight(&mut connect(&Arc::new(client))?)?;
    let fragments: Vec<_> = fragment_message(&hello, LIMIT, FRAME)?.collect();
    let valid = eap_response(fragments[0], request.identifier, FRAME)?;
    for invalid in [
        signed(2, &valid, &[])?,
        signed(2, &valid, &[&[]])?,
        signed(2, &valid, &[&[7; 32]])?,
        signed(2, &valid, &[&state, &state])?,
        signed(2, &valid[..4], &[&state])?,
        signed(2, IDENTITY, &[&state])?,
        signed(
            2,
            &eap_response(fragments[0], request.identifier.wrapping_sub(1), FRAME)?,
            &[&state],
        )?,
        signed(2, &[2, request.identifier, 0, 7, 13, 0x40, 1], &[&state])?, // no total length on the first fragment
    ] {
        assert!(
            server
                .handle_access_request_bytes(&invalid, SECRET, PEER)
                .is_err()
        );
    }
    let valid = signed(2, &valid, &[&state])?;
    let wrong_peer =
        RadiusAccessRequestContext::Udp(SocketAddr::new(ENDPOINT.ip(), ENDPOINT.port() + 1));
    assert!(
        server
            .handle_access_request_bytes(&valid, SECRET, wrong_peer)
            .is_err()
    );
    let next = server.handle_access_request_bytes(&valid, SECRET, PEER)?;
    assert!(
        server
            .handle_access_request_bytes(&valid, SECRET, wrong_peer)
            .is_err()
    );
    let (next_state, next_frame) = decode_challenge(&next, &valid)?;
    let partial = signed(
        3,
        &eap_response(fragments[1], next_frame.identifier, FRAME)?,
        &[&next_state],
    )?;
    let mut bad_continuation = partial.clone();
    *bad_continuation.last_mut().ok_or("missing MA")? ^= 1;
    tokio::time::advance(TTL / 2).await;
    assert!(matches!(
        server.handle_access_request_bytes(&bad_continuation, SECRET, PEER),
        Err(error) if matches!(error.error(), QidError::Unauthorized { .. })
    ));
    replay(&mut server, &valid, &next)?;
    let malformed = signed(
        3,
        &eap_response(
            EapTlsPacket::Data {
                total_len: None,
                more_fragments: false,
                data: &[1],
            },
            next_frame.identifier,
            FRAME,
        )?,
        &[&next_state],
    )?;
    assert!(
        server
            .handle_access_request_bytes(&malformed, SECRET, PEER)
            .is_err()
    );
    let progress = server.handle_access_request_bytes(&partial, SECRET, PEER)?;
    let (last_state, _) = decode_challenge(&progress, &partial)?;
    assert!(
        server
            .handle_access_request_bytes(&valid, SECRET, PEER)
            .is_err()
    );
    tokio::time::advance(TTL / 2).await;
    // An invalid MA cannot consult even an expired cached result or trigger cleanup.
    assert!(matches!(
        server.handle_access_request_bytes(&bad_ma, SECRET, PEER),
        Err(error) if matches!(error.error(), QidError::Unauthorized { .. })
    ));
    assert_eq!(server.expire(), 1);
    assert!(
        server
            .handle_access_request_bytes(&signed(4, IDENTITY, &[&last_state])?, SECRET, PEER)
            .is_err()
    );
    let new = server.handle_access_request_bytes(&other, SECRET, PEER)?;
    let (new_state, _) = decode_challenge(&new, &other)?;
    assert_ne!(new_state, state);
    Ok(())
}

#[test]
fn coordinator_preserves_fatal_tls_alert_for_outer_layer() -> TestResult {
    const FRAME: usize = 300;
    let (_, server_config, _) = configs(&TLS13, true, false)?;
    let mut server = RadiusEapTlsCoordinator::new(Arc::new(server_config), limits(FRAME))?;
    let initial = signed(0, IDENTITY, &[])?;
    let start = server.handle_access_request_bytes(&initial, SECRET, PEER)?;
    let (state, request) = decode_challenge(&start, &initial)?;
    // A complete TLS record with an invalid handshake message provokes a
    // Rustls fatal alert without requiring a live client implementation.
    let invalid_tls = [22, 3, 3, 0, 4, 255, 0, 0, 0];
    let eap = eap_response(
        EapTlsPacket::Data {
            total_len: None,
            more_fragments: false,
            data: &invalid_tls,
        },
        request.identifier,
        FRAME,
    )?;
    let request_bytes = signed(1, &eap, &[&state])?;
    let error = match server.handle_access_request_bytes(&request_bytes, SECRET, PEER) {
        Err(error) => error,
        Ok(_) => return Err("invalid TLS record unexpectedly advanced".into()),
    };
    assert_eq!(error.tls_output().first(), Some(&21)); // TLS Alert record
    let reply = error.reply().ok_or("missing fatal request context")?;
    assert_eq!(legacy_header(reply).0, 1);
    assert_eq!(reply.eap_identifier, request.identifier);
    assert!(server.next_expiry().is_none());
    assert!(
        server
            .handle_access_request_bytes(&request_bytes, SECRET, PEER)
            .is_err()
    );
    Ok(())
}

fn limits_with(frame: usize, max_sessions: usize) -> RadiusEapTlsLimits {
    RadiusEapTlsLimits {
        max_sessions,
        session_ttl: TTL,
        max_tls_input_len: LIMIT,
        max_tls_output_len: LIMIT,
        max_eap_frame_size: frame,
    }
}

/// Drive a fresh handshake on an existing coordinator to method success.
/// Returns the latest request bytes and the cached `SuccessReady` outcome.
fn drive_new_handshake_to_success(
    server: &mut RadiusEapTlsCoordinator,
    client: &mut ClientConnection,
    version: &'static SupportedProtocolVersion,
    frame: usize,
    initial_radius_id: u8,
    cert_der: &[u8],
) -> TestResult<(Vec<u8>, Arc<RadiusEapTlsOutcome>)> {
    let initial = signed(initial_radius_id, IDENTITY, &[])?;
    let mut latest = initial.clone();
    let mut outcome = server.handle_access_request_bytes(&latest, SECRET, PEER)?;
    let mut client_tls = client_flight(client)?;
    let mut sent = 0;
    let mut incoming = EapTlsReassembler::new(LIMIT, frame);
    let mut authorized = false;
    let mut prior_eap_id = IDENTITY[1];
    for _ in 0..64 {
        match &*outcome {
            RadiusEapTlsOutcome::Challenge(_) => {
                let (state, frame_msg) = decode_challenge(&outcome, &latest)?;
                assert_eq!(frame_msg.identifier, prior_eap_id.wrapping_add(1));
                let response = match incoming.push(&frame_msg)? {
                    EapTlsReassembly::NeedAck => EapTlsPacket::Ack,
                    EapTlsReassembly::Message(data) => {
                        receive(client, &data)?;
                        client_tls = client_flight(client)?;
                        sent = 0;
                        if authorized {
                            let mut byte = [1];
                            assert_eq!(std::io::Read::read(&mut client.reader(), &mut byte)?, 1);
                            assert_eq!(byte, [0]);
                        }
                        next_client_packet(&client_tls, &mut sent, frame)?
                    }
                    EapTlsReassembly::Ack | EapTlsReassembly::Start => {
                        next_client_packet(&client_tls, &mut sent, frame)?
                    }
                };
                let eap = eap_response(response, frame_msg.identifier, frame)?;
                let request = signed(latest[1].wrapping_add(1), &eap, &[&state])?;
                outcome = server.handle_access_request_bytes(&request, SECRET, PEER)?;
                latest = request;
                prior_eap_id = frame_msg.identifier;
            }
            RadiusEapTlsOutcome::AuthorizationRequired(authorization) => {
                assert!(!authorized);
                assert_eq!(
                    authorization.peer_certificate_chain(),
                    &[rustls::pki_types::CertificateDer::from_slice(cert_der).clone()]
                );
                assert_eq!(authorization.protocol_version(), version.version);
                outcome = server.begin_success(authorization)?;
                authorized = true;
            }
            RadiusEapTlsOutcome::SuccessReady(success) => {
                assert!(authorized);
                assert_eq!(success.protocol_version(), version.version);
                let msk = server.export_msk(success)?;
                assert_eq!(msk.as_slice(), expected_msk(client, version)?.as_slice());
                // Duplicate remains reproducible.
                let duplicate = server.handle_access_request_bytes(&latest, SECRET, PEER)?;
                assert!(Arc::ptr_eq(&outcome, &duplicate));
                return Ok((latest, outcome));
            }
        }
    }
    Err("handshake did not reach SuccessReady".into())
}

fn drive_new_handshake_to_authorization(
    server: &mut RadiusEapTlsCoordinator,
    client: &mut ClientConnection,
    _version: &'static SupportedProtocolVersion,
    frame: usize,
    initial_radius_id: u8,
) -> TestResult<(Vec<u8>, Arc<RadiusEapTlsOutcome>)> {
    let initial = signed(initial_radius_id, IDENTITY, &[])?;
    let mut latest = initial;
    let mut outcome = server.handle_access_request_bytes(&latest, SECRET, PEER)?;
    let mut client_tls = client_flight(client)?;
    let mut sent = 0;
    let mut incoming = EapTlsReassembler::new(LIMIT, frame);
    for _ in 0..64 {
        match &*outcome {
            RadiusEapTlsOutcome::Challenge(_) => {
                let (state, frame_msg) = decode_challenge(&outcome, &latest)?;
                let response = match incoming.push(&frame_msg)? {
                    EapTlsReassembly::NeedAck => EapTlsPacket::Ack,
                    EapTlsReassembly::Message(data) => {
                        receive(client, &data)?;
                        client_tls = client_flight(client)?;
                        sent = 0;
                        next_client_packet(&client_tls, &mut sent, frame)?
                    }
                    EapTlsReassembly::Ack | EapTlsReassembly::Start => {
                        next_client_packet(&client_tls, &mut sent, frame)?
                    }
                };
                let eap = eap_response(response, frame_msg.identifier, frame)?;
                let request = signed(latest[1].wrapping_add(1), &eap, &[&state])?;
                outcome = server.handle_access_request_bytes(&request, SECRET, PEER)?;
                latest = request;
            }
            RadiusEapTlsOutcome::AuthorizationRequired(_) => return Ok((latest, outcome)),
            RadiusEapTlsOutcome::SuccessReady(_) => {
                return Err("reached SuccessReady before authorization".into());
            }
        }
    }
    Err("handshake did not reach AuthorizationRequired".into())
}

#[test]
fn success_preserves_version_and_msk_for_tls12_and_tls13() -> TestResult {
    const FRAME: usize = 300;
    for version in [&TLS12, &TLS13] {
        let (client_cfg, server_cfg, cert) = configs(version, true, false)?;
        let cert_der = cert.as_ref().ok_or("missing fixture cert")?.der().to_vec();
        let mut client = connect(&Arc::new(client_cfg))?;
        let mut server = RadiusEapTlsCoordinator::new(Arc::new(server_cfg), limits_with(FRAME, 4))?;
        let (latest, outcome) =
            drive_new_handshake_to_success(&mut server, &mut client, version, FRAME, 0, &cert_der)?;
        let RadiusEapTlsOutcome::SuccessReady(success) = &*outcome else {
            return Err("expected SuccessReady".into());
        };
        // Version is exposed for revocation/policy handling.
        assert_eq!(success.protocol_version(), version.version);
        assert_eq!(legacy_header(success.reply()).0, latest[1]);
        // MSK matches the peer exporter and the duplicate outcome.
        let msk = server.export_msk(success)?;
        assert_eq!(msk.as_slice(), expected_msk(&client, version)?.as_slice());
        let duplicate = server.handle_access_request_bytes(&latest, SECRET, PEER)?;
        assert!(Arc::ptr_eq(&outcome, &duplicate));
        let RadiusEapTlsOutcome::SuccessReady(duplicate_success) = &*duplicate else {
            return Err("expected cached SuccessReady".into());
        };
        assert_eq!(
            server.export_msk(duplicate_success)?.as_slice(),
            msk.as_slice()
        );
        // The coordinator never emits Access-Accept/EAP-Success or MPPE: the
        // outcome is a handle, not encoded RADIUS attributes.
        assert!(matches!(&*outcome, RadiusEapTlsOutcome::SuccessReady(_)));
    }
    Ok(())
}

#[test]
fn discard_denies_without_msk_and_frees_bounded_slot() -> TestResult {
    const FRAME: usize = 300;
    for version in [&TLS12, &TLS13] {
        let (client_cfg, server_cfg, _) = configs(version, true, false)?;
        let mut client = connect(&Arc::new(client_cfg))?;
        let mut server = RadiusEapTlsCoordinator::new(Arc::new(server_cfg), limits_with(FRAME, 1))?;
        assert!(server.next_expiry().is_none());
        let (_, outcome) =
            drive_new_handshake_to_authorization(&mut server, &mut client, version, FRAME, 0)?;
        let RadiusEapTlsOutcome::AuthorizationRequired(authorization) = &*outcome else {
            return Err("expected AuthorizationRequired".into());
        };
        assert_eq!(authorization.protocol_version(), version.version);
        assert!(server.next_expiry().is_some());
        server.discard(authorization)?;
        // Denial drops the exchange: no second discard, no success, no replay.
        assert!(server.discard(authorization).is_err());
        assert!(server.begin_success(authorization).is_err());
        assert!(server.next_expiry().is_none());
        // Bounded slot is freed; a fresh handshake can start immediately.
        let initial = signed(10, IDENTITY, &[])?;
        let challenge = server.handle_access_request_bytes(&initial, SECRET, PEER)?;
        assert!(matches!(&*challenge, RadiusEapTlsOutcome::Challenge(_)));
        assert!(server.next_expiry().is_some());
    }
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn expiry_zeroizes_success_msk_while_idle() -> TestResult {
    const FRAME: usize = 300;
    for version in [&TLS12, &TLS13] {
        let (client_cfg, server_cfg, cert) = configs(version, true, false)?;
        let cert_der = cert.as_ref().ok_or("missing fixture cert")?.der().to_vec();
        let mut client = connect(&Arc::new(client_cfg))?;
        let mut server = RadiusEapTlsCoordinator::new(Arc::new(server_cfg), limits_with(FRAME, 4))?;
        let (latest, outcome) =
            drive_new_handshake_to_success(&mut server, &mut client, version, FRAME, 0, &cert_der)?;
        let RadiusEapTlsOutcome::SuccessReady(success) = &*outcome else {
            return Err("expected SuccessReady".into());
        };
        assert_eq!(success.protocol_version(), version.version);
        // MSK is exportable while stored.
        assert!(server.export_msk(success).is_ok());
        let deadline = server.next_expiry().ok_or("missing deadline")?;
        // No traffic: advance past TTL and expire via the idle seam.
        tokio::time::advance(TTL + Duration::from_secs(1)).await;
        assert!(deadline <= tokio::time::Instant::now());
        // Export checks the TTL and removes expired state even with no packet.
        assert!(server.export_msk(success).is_err());
        assert!(server.next_expiry().is_none());
        // Stored MSK is gone and nothing replays.
        assert!(
            server
                .handle_access_request_bytes(&latest, SECRET, PEER)
                .is_err()
        );
    }
    Ok(())
}

#[test]
fn eviction_drops_oldest_success_msk_when_store_full() -> TestResult {
    const FRAME: usize = 300;
    let version = &TLS13;
    let (client_cfg, server_cfg, cert1) = configs(version, true, false)?;
    let cert_der = cert1.as_ref().ok_or("missing fixture cert")?.der().to_vec();
    let client_cfg = Arc::new(client_cfg);
    let mut client1 = connect(&client_cfg)?;
    let mut server = RadiusEapTlsCoordinator::new(Arc::new(server_cfg), limits_with(FRAME, 1))?;
    let (latest1, outcome1) =
        drive_new_handshake_to_success(&mut server, &mut client1, version, FRAME, 0, &cert_der)?;
    let RadiusEapTlsOutcome::SuccessReady(success1) = &*outcome1 else {
        return Err("expected first SuccessReady".into());
    };
    let first_msk = server.export_msk(success1)?;
    // Second success on the same bounded store must evict the oldest receipt.
    // Reuse the same client config/CA so the same server trust verifies it;
    // the fresh handshake still derives a fresh MSK.
    let mut client2 = connect(&client_cfg)?;
    let (_, outcome2) =
        drive_new_handshake_to_success(&mut server, &mut client2, version, FRAME, 50, &cert_der)?;
    let RadiusEapTlsOutcome::SuccessReady(success2) = &*outcome2 else {
        return Err("expected second SuccessReady".into());
    };
    assert!(server.export_msk(success2).is_ok());
    // Eviction zeroized the oldest stored MSK: the first handle now fails and
    // its replay is gone, while the second remains reproducible.
    assert!(server.export_msk(success1).is_err());
    assert!(
        server
            .handle_access_request_bytes(&latest1, SECRET, PEER)
            .is_err()
    );
    assert_eq!(
        server.export_msk(success2)?.as_slice(),
        expected_msk(&client2, version)?.as_slice()
    );
    assert_ne!(
        first_msk.as_slice(),
        server.export_msk(success2)?.as_slice()
    );
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn idle_timer_seam_expires_in_deadline_order_without_traffic() -> TestResult {
    const FRAME: usize = 64;
    let (client_cfg, server_cfg, _) = configs(&TLS13, true, false)?;
    let mut server = RadiusEapTlsCoordinator::new(Arc::new(server_cfg), limits_with(FRAME, 4))?;
    let _client = connect(&Arc::new(client_cfg))?;
    assert!(server.next_expiry().is_none());
    assert_eq!(server.expire(), 0);
    // Admit two staggered sessions; each `start` assigns now + TTL.
    let first = signed(0, IDENTITY, &[])?;
    let first_outcome = server.handle_access_request_bytes(&first, SECRET, PEER)?;
    let first_deadline = server.next_expiry().ok_or("missing first deadline")?;
    let (first_state, _) = decode_challenge(&first_outcome, &first)?;
    tokio::time::advance(Duration::from_secs(10)).await;
    // A distinct initial (different RADIUS id/authenticator) admits a second session.
    let second = signed(1, IDENTITY, &[])?;
    let second_outcome = server.handle_access_request_bytes(&second, SECRET, PEER)?;
    // Earliest deadline still heads the ordered set.
    assert_eq!(server.next_expiry(), Some(first_deadline));
    let second_deadline = first_deadline + Duration::from_secs(10);
    let (second_state, _) = decode_challenge(&second_outcome, &second)?;
    assert_ne!(first_state, second_state);
    // Advance past the first deadline but not the second; idle expiry removes
    // exactly the expired record without touching the live one.
    tokio::time::advance(TTL - Duration::from_secs(10) + Duration::from_secs(1)).await;
    let now = tokio::time::Instant::now();
    assert!(first_deadline <= now);
    assert!(second_deadline > now);
    // Deterministic owner-driven idle cleanup (no traffic since admission).
    assert_eq!(server.expire_at(now), 1);
    assert_eq!(server.next_expiry(), Some(second_deadline));
    // Stale State no longer replays; live State still does.
    assert!(
        server
            .handle_access_request_bytes(&second, SECRET, PEER)
            .is_ok()
    );
    // Advance past the second deadline; the store drains without traffic.
    tokio::time::advance(Duration::from_secs(10)).await;
    assert_eq!(server.expire(), 1);
    assert!(server.next_expiry().is_none());
    assert_eq!(server.expire(), 0);
    Ok(())
}
