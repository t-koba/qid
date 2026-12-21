use super::*;

#[cfg(feature = "radius-tls")]
#[tokio::test(start_paused = true)]
async fn radius_tls_shutdown_closes_idle_and_flushes_only_started_requests() {
    let deadline = Duration::from_secs(10);
    let timeouts = StreamTimeouts {
        handshake: deadline,
        idle: deadline,
        frame: deadline,
        write: deadline,
    };
    let context = RadiusAccessRequestContext::Tls {
        peer_fingerprint: [0; 32],
    };
    let mut frame = vec![0; RADIUS_HEADER_LEN];
    frame[2..4].copy_from_slice(&(RADIUS_HEADER_LEN as u16).to_be_bytes());
    let (running, stop) = tokio::sync::watch::channel(());
    let (_idle_client, idle) = tokio::io::duplex(RADIUS_HEADER_LEN);
    let (mut client, active) = tokio::io::duplex(2 * RADIUS_HEADER_LEN);
    client.write_all(&frame.repeat(2)).await.unwrap();
    let entered = tokio::sync::Notify::new();
    let release = tokio::sync::Notify::new();
    let handle = |_, packet| async {
        entered.notify_one();
        release.notified().await;
        Ok(Some(packet))
    };
    let idle = serve_radius_tls_stream(idle, context, timeouts, stop.clone(), &handle);
    let active = serve_radius_tls_stream(active, context, timeouts, stop, &handle);
    tokio::pin!(idle, active);
    tokio::select! {
        biased;
        _ = &mut idle => panic!("idle stream exited early"),
        _ = &mut active => panic!("active stream exited early"),
        _ = entered.notified() => {}
    }
    drop(running);
    timeout(Duration::from_secs(1), async {
        tokio::select! {
            biased;
            _ = &mut active => panic!("request cancelled"),
            result = idle => result.unwrap(),
        }
        release.notify_one();
        active.await.unwrap();
        let mut response = Vec::new();
        client.read_to_end(&mut response).await.unwrap();
        assert_eq!(response, frame);
    })
    .await
    .unwrap();
}

#[cfg(feature = "radius-tls")]
#[tokio::test(start_paused = true)]
async fn radius_tls_blocked_response_write_closes_stream() {
    let (mut client, server) = tokio::io::duplex(RADIUS_HEADER_LEN);
    let mut request = vec![0; RADIUS_HEADER_LEN];
    request[2..4].copy_from_slice(&(RADIUS_HEADER_LEN as u16).to_be_bytes());
    client.write_all(&request).await.unwrap();

    let mut response = vec![0; RADIUS_HEADER_LEN + 1];
    response[2..4].copy_from_slice(&((RADIUS_HEADER_LEN + 1) as u16).to_be_bytes());
    let context = RadiusAccessRequestContext::Tls {
        peer_fingerprint: [0; 32],
    };
    let deadline = Duration::from_secs(1);
    let timeouts = StreamTimeouts {
        handshake: deadline,
        idle: 10 * deadline,
        frame: 10 * deadline,
        write: deadline,
    };
    let (_running, stop) = tokio::sync::watch::channel(());
    timeout(
        2 * deadline,
        serve_radius_tls_stream(server, context, timeouts, stop, &|_, _| async {
            Ok(Some(response.clone()))
        }),
    )
    .await
    .expect("a blocked write must not outlive its deadline")
    .expect("a write timeout must close the stream without an I/O error");

    let mut partial = Vec::new();
    client.read_to_end(&mut partial).await.unwrap();
    assert_eq!(partial, response[..RADIUS_HEADER_LEN]);
}

#[cfg(feature = "radius-tls")]
async fn start_response_peer(
    response: Vec<u8>,
    keep_open: bool,
) -> (RadiusTlsConfig, tokio::task::JoinHandle<()>) {
    use std::net::Ipv4Addr;
    use tokio::net::TcpListener;

    let cert = rcgen::generate_simple_self_signed(vec!["127.0.0.1".into()])
        .expect("generate test certificate");
    let cert_der = cert.cert.der().as_ref().to_vec();
    let key_der = cert.key_pair.serialize_der();
    let server_config = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .expect("configure test TLS versions")
    .with_no_client_auth()
    .with_single_cert(
        vec![rustls_pki_types::CertificateDer::from(cert_der.clone())],
        rustls_pki_types::PrivatePkcs8KeyDer::from(key_der.clone()).into(),
    )
    .expect("configure test TLS certificate");
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("bind test TLS peer");
    let address = listener.local_addr().expect("test TLS peer address");
    let server = tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.expect("accept test TLS client");
        let mut stream = TlsAcceptor::from(Arc::new(server_config))
            .accept(tcp)
            .await
            .expect("complete test TLS handshake");
        let mut header = [0; 4];
        stream
            .read_exact(&mut header)
            .await
            .expect("read request header");
        let request_len = u16::from_be_bytes([header[2], header[3]]) as usize;
        let mut body = vec![0; request_len - header.len()];
        stream
            .read_exact(&mut body)
            .await
            .expect("read request body");
        stream.write_all(&response).await.expect("write response");
        if keep_open {
            std::future::pending::<()>().await;
        }
    });
    (
        RadiusTlsConfig {
            server_address: Ipv4Addr::LOCALHOST.to_string(),
            server_port: address.port(),
            certificate_der: cert_der,
            private_key_der: key_der,
            ca_certificate_der: Some(cert.cert.der().as_ref().to_vec()),
        },
        server,
    )
}

#[test]
fn radius_tls_config_construct() {
    let config = RadiusTlsConfig {
        server_address: "127.0.0.1".to_string(),
        server_port: 2083,
        certificate_der: vec![0x00],
        private_key_der: vec![0x00],
        ca_certificate_der: None,
    };
    assert_eq!(config.server_port, 2083);
}

#[cfg(feature = "radius-tls")]
#[tokio::test]
async fn radius_tls_client_rejects_oversized_response_header_and_accepts_maximum_frame() {
    use crate::{
        RADIUS_MAX_ATTRIBUTE_VALUE_LEN, RadiusAttribute, RadiusCode, RadiusPacket,
        encode_radius_packet, parse_radius_packet,
    };

    let request = encode_radius_packet(&RadiusPacket {
        code: RadiusCode::AccessRequest,
        identifier: 7,
        authenticator: [0x45; 16],
        attributes: Vec::new(),
    });
    let oversized = vec![RadiusCode::AccessReject.as_byte(), request[1], 0x10, 0x01];
    let (config, server) = start_response_peer(oversized, true).await;
    let result = tokio::time::timeout(
        Duration::from_secs(2),
        send_radius_over_tls(&config, &request),
    )
    .await;
    server.abort();
    assert!(matches!(
        result,
        Ok(Err(QidError::BadRequest { message }))
            if message.contains("response length is outside the supported range")
    ));
    let _ = server.await;

    const FULL_ATTRS: usize = 15;
    const TAIL_VALUE: usize = RADIUS_MAX_PACKET_LEN
        - RADIUS_HEADER_LEN
        - FULL_ATTRS * (RADIUS_MAX_ATTRIBUTE_VALUE_LEN + 2)
        - 2;
    let full_value = [0; RADIUS_MAX_ATTRIBUTE_VALUE_LEN];
    let tail_value = [0; TAIL_VALUE];
    let mut attributes = (0..FULL_ATTRS)
        .map(|_| RadiusAttribute {
            kind: 200,
            value: &full_value,
        })
        .collect::<Vec<_>>();
    attributes.push(RadiusAttribute {
        kind: 200,
        value: &tail_value,
    });
    let boundary = encode_radius_packet(&RadiusPacket {
        code: RadiusCode::AccessReject,
        identifier: request[1],
        authenticator: [0xa5; 16],
        attributes,
    });
    assert_eq!(boundary.len(), RADIUS_MAX_PACKET_LEN);
    assert!(parse_radius_packet(&boundary).is_ok());
    let (config, server) = start_response_peer(boundary.clone(), false).await;
    let response = tokio::time::timeout(
        Duration::from_secs(2),
        send_radius_over_tls(&config, &request),
    )
    .await
    .expect("maximum-length response read must complete")
    .expect("maximum-length response framing must be accepted");
    assert_eq!(response, boundary);
    server.await.expect("test TLS peer task");
}

#[cfg(feature = "radius-tls")]
#[test]
fn radius_tls_packets_are_bounded_and_length_consistent() {
    let mut packet = vec![0; RADIUS_HEADER_LEN];
    packet[2..4].copy_from_slice(&(RADIUS_HEADER_LEN as u16).to_be_bytes());
    assert!(validate_radius_packet_length(&packet).is_ok());

    packet.push(0);
    assert!(validate_radius_packet_length(&packet).is_err());

    let mut oversized = vec![0; RADIUS_MAX_PACKET_LEN + 1];
    oversized[2..4].copy_from_slice(&((RADIUS_MAX_PACKET_LEN + 1) as u16).to_be_bytes());
    assert!(validate_radius_packet_length(&oversized).is_err());
}
