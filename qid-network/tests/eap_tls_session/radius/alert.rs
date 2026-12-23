use super::super::{TestResult, configs};
use super::*;
use qid_network::{eap_tls::EapTlsPacket, radius_eap_tls::RadiusEapTlsCoordinator};
use rustls::version::TLS13;
use std::sync::Arc;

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
