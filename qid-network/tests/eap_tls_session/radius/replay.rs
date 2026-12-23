use super::super::{LIMIT, TestResult, client_flight, configs, connect, receive};
use super::*;
use qid_network::{
    eap_tls::{EapTlsPacket, EapTlsReassembler, EapTlsReassembly},
    parse_radius_packet,
    radius_eap_tls::{RadiusEapTlsCoordinator, RadiusEapTlsOutcome},
};
use rustls::version::{TLS12, TLS13};
use std::sync::Arc;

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
