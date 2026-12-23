use super::{LIMIT, TestResult, client_flight, receive};
use std::{
    net::{Ipv4Addr, SocketAddr},
    sync::Arc,
    time::Duration,
};

use hmac::{Hmac, Mac};
use md5::{Digest, Md5};
use qid_network::{
    EapCode, EapFrame, EapMethod, RadiusAttribute, RadiusCode, RadiusPacket, attrs,
    eap_tls::{EapTlsPacket, EapTlsReassembler, EapTlsReassembly, fragment_message},
    encode_radius_packet, parse_eap_frame, parse_radius_packet,
    radius_eap_tls::{RadiusEapTlsCoordinator, RadiusEapTlsLimits, RadiusEapTlsOutcome},
    server::{RadiusAccessDecision, RadiusAccessRequestContext},
};
use rustls::version::TLS12;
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

mod alert;
mod expiry;
mod msk;
mod replay;
mod validation;
