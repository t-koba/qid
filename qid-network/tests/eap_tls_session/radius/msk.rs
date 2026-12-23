use super::super::{LIMIT, TestResult, client_flight, configs, connect, receive};
use super::*;
use qid_network::{
    eap_tls::{EapTlsPacket, EapTlsReassembler, EapTlsReassembly},
    radius_eap_tls::{RadiusEapTlsCoordinator, RadiusEapTlsOutcome},
};
use rustls::version::{TLS12, TLS13};
use rustls::{ClientConnection, SupportedProtocolVersion};
use std::sync::Arc;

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
