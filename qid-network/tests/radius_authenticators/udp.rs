use super::*;
use qid_network::{
    RADIUS_MAX_PACKET_LEN, RadiusCode, parse_radius_packet,
    server::{self, RadiusAccessDecision, RadiusAccessRequest},
};
use std::{
    net::Ipv4Addr,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};
use tokio::net::UdpSocket;

#[tokio::test]
async fn udp_listener_replays_exact_duplicate_without_authorizing_again() {
    let server = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let client = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    client.connect(server.local_addr().unwrap()).await.unwrap();
    let (stop, shutdown) = tokio::sync::oneshot::channel();
    let calls = Arc::new(AtomicUsize::new(0));
    let authorizer: server::RadiusAccessAuthorizer = Arc::new({
        let calls = calls.clone();
        move |_, _: &str, _: RadiusAccessRequest<'_>| {
            Box::pin(std::future::ready(RadiusAccessDecision::Accept {
                reply_message: calls.fetch_add(1, Ordering::Relaxed).to_string(),
                session_timeout_seconds: None,
            }))
        }
    });
    let listener = tokio::spawn(server::run_radius_server_with_socket(
        server,
        SECRET.to_vec(),
        authorizer,
        shutdown,
    ));
    let mut packet = wire(ACCESS_MA);
    // Even padding beyond the RADIUS Length and the protocol's maximum packet
    // length is part of the UDP datagram identity.
    packet.resize(RADIUS_MAX_PACKET_LEN + 1, 0);
    let exchange = async |packet: &[u8]| {
        client.send(packet).await.unwrap();
        let mut response = vec![0; RADIUS_MAX_PACKET_LEN];
        let len = tokio::time::timeout(Duration::from_secs(3), client.recv(&mut response))
            .await
            .unwrap()
            .unwrap();
        response.truncate(len);
        response
    };
    let first = exchange(&packet).await;
    assert_eq!(
        parse_radius_packet(&first).unwrap().code,
        RadiusCode::AccessAccept
    );
    assert!(
        exchange(&packet).await == first,
        "replay changed the encoded response"
    );
    assert_eq!(calls.load(Ordering::Relaxed), 1);
    packet[RADIUS_MAX_PACKET_LEN] = 1;
    assert!(
        exchange(&packet).await != first,
        "different datagram returned a cached response"
    );
    assert_eq!(calls.load(Ordering::Relaxed), 2);
    stop.send(()).unwrap();
    listener.await.unwrap().unwrap();
}
