use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
    time::timeout,
};
use tokio_rustls::{TlsConnector, client::TlsStream};

use qid_network::server::RadiusAccessDecision;

use super::*;

const IO_TIMEOUT: Duration = Duration::from_secs(5);

fn transport_config(
    addr: SocketAddr,
    [Identity(ca, _), Identity(server, key), _]: &[Identity; 3],
    realm: &mut RealmConfig,
    clients: &[&Identity],
) -> anyhow::Result<RadiusTlsServerConfig> {
    let aaa = &mut realm.protocols.network_aaa;
    aaa.radius_tls = true;
    aaa.radius_tls_client_fingerprints = clients
        .iter()
        .map(|Identity(cert, _)| sha256_hex(cert.der()).to_ascii_uppercase())
        .collect();
    let limits = aaa.radius_tls_connection_limits;
    Ok(RadiusTlsServerConfig {
        bind_address: addr.to_string(),
        certificate_der: server.der().to_vec(),
        private_key_der: key.serialize_der(),
        client_ca_certificate_der: ca.der().to_vec(),
        client_fingerprints: aaa.radius_tls_client_pins(&realm.id)?,
        max_connections: limits.max_connections,
        handshake_timeout: Duration::from_secs(limits.handshake_timeout_seconds),
        idle_timeout: Duration::from_secs(limits.idle_timeout_seconds),
        frame_timeout: Duration::from_secs(limits.frame_timeout_seconds),
        write_timeout: Duration::from_secs(limits.write_timeout_seconds),
    })
}

async fn connect(
    addr: SocketAddr,
    ca: &Certificate,
    Identity(cert, key): &Identity,
) -> anyhow::Result<TlsStream<TcpStream>> {
    let mut roots = RootCertStore::empty();
    roots.add(ca.der().clone())?;
    let config = ClientConfig::builder_with_provider(Arc::new(default_provider()))
        // TLS 1.2 makes client receipt of the server's Finished follow client authentication.
        .with_protocol_versions(&[&TLS12])?
        .with_root_certificates(roots)
        .with_client_auth_cert(
            vec![cert.der().clone()],
            PrivatePkcs8KeyDer::from(key.serialize_der()).into(),
        )?;
    let connector = TlsConnector::from(Arc::new(config));
    Ok(timeout(IO_TIMEOUT, async {
        connector
            .connect(
                "localhost".try_into().expect("valid DNS name"),
                TcpStream::connect(addr).await?,
            )
            .await
    })
    .await??)
}

async fn exchange_tls(
    stream: &mut TlsStream<TcpStream>,
    request: &[u8],
) -> anyhow::Result<Vec<u8>> {
    timeout(IO_TIMEOUT, async {
        stream.write_all(request).await?;
        let mut header = [0; 4];
        stream.read_exact(&mut header).await?;
        let length = u16::from_be_bytes([header[2], header[3]]) as usize;
        ensure!((20..=RADIUS_MAX_PACKET_LEN).contains(&length));
        let mut response = vec![0; length];
        response[..4].copy_from_slice(&header);
        stream.read_exact(&mut response[4..]).await?;
        Ok(response)
    })
    .await?
}

#[tokio::test]
async fn radsec_requires_pinned_leaves_and_authorizes_non_eap() -> anyhow::Result<()> {
    let db_dir = test_db_dir()?;
    let mut config = crate::tests::minimal_config();
    let realm = &mut config.realms[0];
    let repo = provision_repo(db_dir.path(), realm).await?;
    let authorizer = crate::build_radius_authorizer(repo, &realm.id, false).await?;
    let pki = issue_pki("localhost")?;
    let [Identity(ca, ca_key), _, mapped] = &pki;
    let unmapped = issue_leaf(ca, ca_key, "unmapped", ExtendedKeyUsagePurpose::ClientAuth)?;
    let tcp = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).await?;
    let addr = tcp.local_addr()?;
    // Pin the CA too: a non-leaf match must not admit its other valid clients.
    let config = transport_config(addr, &pki, realm, &[&pki[0], mapped])?;
    let (stop, shutdown) = oneshot::channel();
    let server = tokio::spawn(serve_radsec(
        config,
        tcp,
        SECRET.to_vec(),
        authorizer,
        None,
        shutdown,
    ));
    let accept = request(10, None, &[]);
    let mut denied = connect(addr, ca, &unmapped).await?;
    if timeout(IO_TIMEOUT, denied.write_all(&accept))
        .await?
        .is_ok()
    {
        let mut byte = [0];
        assert!(!matches!(
            timeout(IO_TIMEOUT, denied.read(&mut byte)).await?,
            Ok(1)
        ));
    }
    let mut stream = connect(addr, ca, mapped).await?;
    let reject = request_for(b"unknown", 11, None, &[]);
    for (wire, expected) in [
        (&accept, RadiusCode::AccessAccept),
        (&reject, RadiusCode::AccessReject),
    ] {
        assert_eq!(
            verify(wire, &exchange_tls(&mut stream, wire).await?)?.code,
            expected
        );
    }
    let mut forged = accept;
    *forged.last_mut().context("signed request")? ^= 1;
    stream.write_all(&forged).await?;
    let mut byte = [0];
    assert!(!matches!(
        timeout(IO_TIMEOUT, stream.read(&mut byte)).await?,
        Ok(1)
    ));
    stop.send(()).ok();
    server.await??;
    Ok(())
}

// A second valid request on the same connection proves the preceding packet
// was processed without replying, with no sleep or negative-response timeout.
async fn assert_silent(stream: &mut TlsStream<TcpStream>, wire: &[u8]) -> anyhow::Result<()> {
    timeout(IO_TIMEOUT, stream.write_all(wire)).await??;
    let sentinel = request(200, None, &[]);
    let response = exchange_tls(stream, &sentinel).await?;
    assert_eq!(verify(&sentinel, &response)?.code, RadiusCode::AccessReject);
    Ok(())
}

#[tokio::test]
async fn radsec_only_listener_authorizes_eap_tls_without_udp_bind() -> anyhow::Result<()> {
    let dir = tempfile::tempdir()?;
    let db_dir = test_db_dir()?;
    let mut config = crate::tests::minimal_config();
    config.profile = crate::DeploymentProfile::NetworkAaa;
    let realm = &mut config.realms[0];
    let tls = configure(dir.path(), realm, &TLS13, true)?;
    let pki = issue_pki("localhost")?;
    let [Identity(ca, _), _, peer] = &pki;
    let probe = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).await?;
    let addr = probe.local_addr()?;
    configure_radsec_only(dir.path(), realm, addr, &pki, std::str::from_utf8(SECRET)?)?;
    let repo = provision_repo(db_dir.path(), realm).await?;
    drop(probe);
    let listeners = crate::start_network_aaa_listeners(&config, repo).await?;
    let mut stream = connect(addr, ca, peer).await?;
    let non_eap = request(1, None, &[]);
    assert_eq!(
        verify(&non_eap, &exchange_tls(&mut stream, &non_eap).await?)?.code,
        RadiusCode::AccessReject,
    );
    drive_eap_tls(tls, &TLS13, true, async |wire| {
        exchange_tls(&mut stream, wire).await
    })
    .await?;
    for listener in listeners {
        let _ = listener.send(());
    }
    Ok(())
}

#[tokio::test]
async fn radsec_eap_challenge_success_and_replay_are_bound_to_the_tls_leaf() -> anyhow::Result<()> {
    let dir = tempfile::tempdir()?;
    let db_dir = test_db_dir()?;
    let mut config = crate::tests::minimal_config();
    let realm = &mut config.realms[0];
    let tls = configure(dir.path(), realm, &TLS13, true)?;
    let repo = provision_repo(db_dir.path(), realm).await?;
    let authorizer = crate::build_radius_authorizer(repo.clone(), &realm.id, true).await?;
    let runtime = RadiusEapTls::new(realm)?.context("runtime not configured")?;
    // Outer NAS certificates are distinct from the EAP user certificate.
    let pki = issue_pki("localhost")?;
    let [Identity(ca, ca_key), _, peer_a] = &pki;
    let peer_b = issue_leaf(ca, ca_key, "peer-b", ExtendedKeyUsagePurpose::ClientAuth)?;
    let tcp = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).await?;
    let addr = tcp.local_addr()?;
    let config = transport_config(addr, &pki, realm, &[peer_a, &peer_b])?;
    let udp = UdpSocket::bind((std::net::Ipv4Addr::LOCALHOST, 0)).await?;
    let udp_client = UdpSocket::bind((std::net::Ipv4Addr::LOCALHOST, 0)).await?;
    udp_client.connect(udp.local_addr()?).await?;
    let (tx, rx) = mpsc::channel(1);
    let (stop_udp, udp_shutdown) = oneshot::channel();
    let (stop_tls, tls_shutdown) = oneshot::channel();
    let coordinator = tokio::spawn(runtime.serve(
        Some(udp),
        SECRET.to_vec(),
        authorizer.clone(),
        repo,
        Some(rx),
        udp_shutdown,
    ));
    let server = tokio::spawn(serve_radsec(
        config,
        tcp,
        SECRET.to_vec(),
        authorizer,
        Some(tx),
        tls_shutdown,
    ));
    let mut a = connect(addr, ca, peer_a).await?;
    let mut b = connect(addr, ca, &peer_b).await?;
    let mut first_accept = None;
    let terminal = drive_eap_tls(tls, &TLS13, true, async |wire| {
        if wire[1] == 4 {
            // B has a trusted, pinned certificate and valid RADIUS MAC, but not A's State.
            assert_silent(&mut b, wire).await?;
        }
        let response = exchange_tls(&mut a, wire).await?;
        if wire[1] == 3 {
            // An exact initial retransmit under the same leaf can reconnect.
            a = connect(addr, ca, peer_a).await?;
            assert_eq!(exchange_tls(&mut a, wire).await?, response);
            // Both B and UDP have a different context, so no initial replay;
            // a new session is denied because A occupies the sole realm slot.
            for other in [
                exchange_tls(&mut b, wire).await?,
                exchange(&udp_client, wire).await?,
            ] {
                assert_eq!(verify(wire, &other)?.code, RadiusCode::AccessReject);
            }
        }
        if parse_radius_packet(&response)?.code == RadiusCode::AccessAccept {
            first_accept = Some(response.clone());
        }
        Ok(response)
    })
    .await?;
    assert_silent(&mut b, &terminal).await?;
    drop(a);
    let mut a = connect(addr, ca, peer_a).await?;
    let replay = exchange_tls(&mut a, &terminal).await?;
    ensure!(
        replay == first_accept.context("missing first Access-Accept")?,
        "RadSec terminal Access-Accept replay changed after reconnect"
    );
    stop_tls.send(()).ok();
    stop_udp.send(()).ok();
    server.await??;
    coordinator.await?;
    Ok(())
}

#[tokio::test]
async fn radsec_enforces_connection_cap() -> anyhow::Result<()> {
    let mut config = crate::tests::minimal_config();
    let realm = &mut config.realms[0];
    let pki = issue_pki("localhost")?;
    let [Identity(ca, _), _, mapped] = &pki;
    let tcp = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).await?;
    let addr = tcp.local_addr()?;
    let mut tls = transport_config(addr, &pki, realm, &[mapped])?;
    tls.max_connections = 1;
    tls.handshake_timeout = Duration::from_millis(250);
    let (stop, shutdown) = oneshot::channel();
    let server = tokio::spawn(serve_radsec(
        tls,
        tcp,
        SECRET.to_vec(),
        Arc::new(|_, _, _| RadiusAccessDecision::Reject {
            reply_message: "unused".into(),
        }),
        None,
        shutdown,
    ));
    let _first = connect(addr, ca, mapped).await?;
    let mut second = TcpStream::connect(addr).await?;
    let mut byte = [0];
    assert_eq!(timeout(IO_TIMEOUT, second.read(&mut byte)).await??, 0);
    stop.send(()).ok();
    server.await??;
    Ok(())
}

#[tokio::test]
async fn radsec_expires_incomplete_tls_handshakes() -> anyhow::Result<()> {
    let mut config = crate::tests::minimal_config();
    let realm = &mut config.realms[0];
    let pki = issue_pki("localhost")?;
    let [_, _, mapped] = &pki;
    let tcp = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).await?;
    let addr = tcp.local_addr()?;
    let mut tls = transport_config(addr, &pki, realm, &[mapped])?;
    tls.max_connections = 2;
    tls.handshake_timeout = Duration::from_millis(250);
    let (stop, shutdown) = oneshot::channel();
    let server = tokio::spawn(serve_radsec(
        tls,
        tcp,
        SECRET.to_vec(),
        Arc::new(|_, _, _| RadiusAccessDecision::Reject {
            reply_message: "unused".into(),
        }),
        None,
        shutdown,
    ));
    let mut incomplete = TcpStream::connect(addr).await?;
    let mut byte = [0];
    assert_eq!(timeout(IO_TIMEOUT, incomplete.read(&mut byte)).await??, 0);
    stop.send(()).ok();
    server.await??;
    Ok(())
}

#[tokio::test]
async fn radsec_reclaims_stalled_authenticated_streams() -> anyhow::Result<()> {
    let mut config = crate::tests::minimal_config();
    let realm = &mut config.realms[0];
    let pki = issue_pki("localhost")?;
    let [Identity(ca, ca_key), _, stalled_peer] = &pki;
    let healthy_peer = issue_leaf(ca, ca_key, "healthy", ExtendedKeyUsagePurpose::ClientAuth)?;
    let wire = request(10, None, &[]);
    let deadline = Duration::from_millis(500);

    for prefix_len in [0, 1, 5] {
        let tcp = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).await?;
        let addr = tcp.local_addr()?;
        let mut tls = transport_config(addr, &pki, realm, &[stalled_peer, &healthy_peer])?;
        tls.max_connections = 1;
        // Only the expected stage can expire during this test case.
        if prefix_len == 0 {
            tls.idle_timeout = deadline;
        } else {
            tls.frame_timeout = deadline;
        }
        let (stop, shutdown) = oneshot::channel();
        let server = tokio::spawn(serve_radsec(
            tls,
            tcp,
            SECRET.to_vec(),
            Arc::new(|_, _, _| RadiusAccessDecision::Reject {
                reply_message: "test policy".into(),
            }),
            None,
            shutdown,
        ));
        let mut stalled = connect(addr, ca, stalled_peer).await?;
        assert_eq!(
            verify(&wire, &exchange_tls(&mut stalled, &wire).await?)?.code,
            RadiusCode::AccessReject,
        );
        if prefix_len != 0 {
            timeout(IO_TIMEOUT, async {
                stalled.write_all(&wire[..prefix_len]).await?;
                stalled.flush().await
            })
            .await??;
        }
        let mut byte = [0];
        match timeout(IO_TIMEOUT, stalled.read(&mut byte))
            .await
            .with_context(|| format!("connection with {prefix_len} bytes of next frame stalled"))?
        {
            Ok(0) => {}
            Err(error) if error.kind() == std::io::ErrorKind::UnexpectedEof => {}
            result => anyhow::bail!("expected timeout to close stalled stream, got {result:?}"),
        }

        // Keep the stalled client alive; only the server deadline frees its slot.
        let mut healthy = connect(addr, ca, &healthy_peer).await?;
        assert_eq!(
            verify(&wire, &exchange_tls(&mut healthy, &wire).await?)?.code,
            RadiusCode::AccessReject,
        );
        stop.send(()).ok();
        server.await??;
    }
    Ok(())
}
