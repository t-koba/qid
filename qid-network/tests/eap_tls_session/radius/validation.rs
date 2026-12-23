use super::super::{LIMIT, TestResult, client_flight, configs, connect};
use super::*;
use qid_core::error::QidError;
use qid_network::{
    eap_tls::{EapTlsPacket, fragment_message},
    radius_eap_tls::{RadiusEapTlsCoordinator, RadiusEapTlsLimits},
    server::RadiusAccessRequestContext,
};
use rustls::version::TLS13;
use std::{net::SocketAddr, sync::Arc, time::Duration};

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
