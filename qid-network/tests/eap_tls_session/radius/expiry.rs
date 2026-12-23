use super::super::{TestResult, configs, connect};
use super::*;
use qid_network::radius_eap_tls::{RadiusEapTlsCoordinator, RadiusEapTlsOutcome};
use rustls::version::{TLS12, TLS13};
use std::{sync::Arc, time::Duration};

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
