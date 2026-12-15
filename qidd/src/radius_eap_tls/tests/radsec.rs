use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
    time::timeout,
};
use tokio_rustls::{TlsConnector, client::TlsStream};

use qid_network::server::RadiusAccessDecision;

use super::*;

const IO_TIMEOUT: Duration = Duration::from_secs(5);

fn accepting_accounting_sink() -> std::sync::Arc<dyn qid_network::server::RadiusAccountingSink> {
    std::sync::Arc::new(
        qid_network::server::StdoutRadiusAccountingSink::with_writer(std::sync::Arc::new(
            std::sync::Mutex::new(Box::new(std::io::sink()) as Box<dyn std::io::Write + Send>),
        )),
    )
}

struct FailingAccountingSink;

impl qid_network::server::RadiusAccountingSink for FailingAccountingSink {
    fn record(
        &self,
        _record: &qid_network::server::RadiusAccountingRecord,
    ) -> qid_core::QidResult<()> {
        Err(qid_core::QidError::Internal {
            message: "test accounting sink failure".to_string(),
        })
    }
}

fn failing_accounting_sink() -> std::sync::Arc<dyn qid_network::server::RadiusAccountingSink> {
    std::sync::Arc::new(FailingAccountingSink)
}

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
        profile: aaa.radius_tls_profile,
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
    identity: &Identity,
) -> anyhow::Result<TlsStream<TcpStream>> {
    // TLS 1.2 makes client receipt of the server's Finished follow client authentication.
    connect_with_tls(addr, ca, identity, &TLS12, None).await
}

async fn connect_with_tls(
    addr: SocketAddr,
    ca: &Certificate,
    Identity(cert, key): &Identity,
    version: &'static SupportedProtocolVersion,
    alpn: Option<&[u8]>,
) -> anyhow::Result<TlsStream<TcpStream>> {
    let mut roots = RootCertStore::empty();
    roots.add(ca.der().clone())?;
    let mut config = ClientConfig::builder_with_provider(Arc::new(default_provider()))
        .with_protocol_versions(&[version])?
        .with_root_certificates(roots)
        .with_client_auth_cert(
            vec![cert.der().clone()],
            PrivatePkcs8KeyDer::from(key.serialize_der()).into(),
        )?;
    config.alpn_protocols = alpn.into_iter().map(<[u8]>::to_vec).collect();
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
        Some(SECRET.to_vec()),
        false,
        false,
        authorizer,
        None,
        accepting_accounting_sink(),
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
    let mut tls13 = connect_with_tls(addr, ca, mapped, &TLS13, Some(b"radius/1.1")).await?;
    assert_eq!(tls13.get_ref().1.alpn_protocol(), None);
    assert_eq!(
        verify(&accept, &exchange_tls(&mut tls13, &accept).await?)?.code,
        RadiusCode::AccessAccept,
    );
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

#[tokio::test]
async fn radsec_v11_requires_tls13_and_alpn() -> anyhow::Result<()> {
    let mut config = crate::tests::minimal_config();
    let realm = &mut config.realms[0];
    realm.protocols.network_aaa.radius_tls_profile = RadiusTlsProfile::RadiusV11;
    let pki = issue_pki("localhost")?;
    let [Identity(ca, _), _, peer] = &pki;
    let tcp = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).await?;
    let addr = tcp.local_addr()?;
    let config = transport_config(addr, &pki, realm, &[peer])?;
    let (stop, shutdown) = oneshot::channel();
    let server = tokio::spawn(run_radius_over_tls_server_with_listener(
        config,
        tcp,
        |_, packet| async { Ok(Some(packet)) },
        shutdown,
    ));
    let alpn = &b"radius/1.1"[..];
    for (version, offered, alert) in [
        (&TLS12, alpn, rustls::AlertDescription::ProtocolVersion),
        (
            &TLS13,
            &b"radius/1.0"[..],
            rustls::AlertDescription::NoApplicationProtocol,
        ),
    ] {
        let error = connect_with_tls(addr, ca, peer, version, Some(offered))
            .await
            .unwrap_err();
        let tls_error = error
            .downcast_ref::<std::io::Error>()
            .and_then(std::io::Error::get_ref)
            .and_then(|source| source.downcast_ref::<rustls::Error>());
        assert_eq!(
            tls_error,
            Some(&rustls::Error::AlertReceived(alert)),
            "{error:#}"
        );
    }
    let mut stream = connect_with_tls(addr, ca, peer, &TLS13, None).await?;
    assert_eq!(stream.get_ref().1.alpn_protocol(), None);
    match timeout(IO_TIMEOUT, stream.read(&mut [0])).await? {
        Ok(0) => {}
        Err(error) if error.kind() == std::io::ErrorKind::UnexpectedEof => {}
        result => anyhow::bail!("expected stream closure without ALPN, got {result:?}"),
    }
    stop.send(()).ok();
    server.await??;
    Ok(())
}

#[tokio::test]
async fn radsec_v11_access_uses_neither_a_secret_nor_message_authenticator() -> anyhow::Result<()> {
    let dir = tempfile::tempdir()?;
    let db_dir = test_db_dir()?;
    let mut config = crate::tests::minimal_config();
    config.profile = crate::DeploymentProfile::NetworkAaa;
    let realm = &mut config.realms[0];
    let pki = issue_pki("localhost")?;
    let [Identity(ca, _), _, peer] = &pki;
    let probe = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).await?;
    let addr = probe.local_addr()?;
    configure_radsec_only(dir.path(), realm, addr, &pki, None)?;
    realm.protocols.network_aaa.radius_tls_profile = RadiusTlsProfile::RadiusV11;
    let repo = provision_repo(db_dir.path(), realm).await?;
    drop(probe);
    let listeners = crate::start_network_aaa_listeners(&config, repo).await?;
    let alpn = Some(&b"radius/1.1"[..]);
    let mut stream = connect_with_tls(addr, ca, peer, &TLS13, alpn).await?;
    assert_eq!(stream.get_ref().1.alpn_protocol(), alpn);
    // Accounting is unsupported, but RFC 9765 §6.1 requires a reply on this stream.
    use qid_network::radius_attrs::{ACCT_SESSION_ID, ACCT_STATUS_TYPE, NAS_IP_ADDRESS};
    let accounting = encode_radius_v11_packet(&RadiusV11Packet {
        code: RadiusCode::AccountingRequest,
        token: [0xff, 2, 0, 0x80],
        attributes: vec![
            RadiusAttribute {
                kind: ACCT_STATUS_TYPE,
                value: &1u32.to_be_bytes(),
            },
            RadiusAttribute {
                kind: ACCT_SESSION_ID,
                value: b"test-session",
            },
            RadiusAttribute {
                kind: NAS_IP_ADDRESS,
                value: &[192, 0, 2, 1],
            },
        ],
    })?;
    assert_v11_protocol_error(&mut stream, &accounting, 405).await?;

    let mut malformed = request_v11(USER, 6, None, &[], false)?;
    malformed[21] = 1; // Invalid TLV length in a framed Access-Request.
    assert_v11_protocol_error(&mut stream, &malformed, 404).await?;

    let invalid_eap = request_v11(USER, 7, None, &IDENTITY[..4], false)?;
    assert_v11_protocol_error(&mut stream, &invalid_eap, 404).await?;

    for (user, id, bogus_mac, code) in [
        (USER, 3, false, RadiusCode::AccessAccept),
        (USER, 4, true, RadiusCode::AccessAccept),
        (&b"unknown"[..], 5, false, RadiusCode::AccessReject),
    ] {
        let wire = request_v11(user, id, None, &[], bogus_mac)?;
        let response = exchange_tls(&mut stream, &wire).await?;
        assert_eq!(verify_v11(&wire, &response)?.code, code);
    }
    for listener in listeners {
        listener.send(()).ok();
    }
    Ok(())
}

async fn assert_v11_protocol_error(
    stream: &mut TlsStream<TcpStream>,
    request: &[u8],
    expected: u32,
) -> anyhow::Result<()> {
    let response = exchange_tls(stream, request).await?;
    let error = verify_v11(request, &response)?;
    assert_eq!(response[0], 52);
    assert_eq!(error.code, RadiusCode::ProtocolError);
    let [cause] = error.attributes.as_slice() else {
        anyhow::bail!("expected only Error-Cause in the Protocol-Error response");
    };
    assert_eq!(cause.kind, 101);
    assert_eq!(cause.value, expected.to_be_bytes());
    Ok(())
}

#[tokio::test]
async fn radsec_v11_eap_tls_uses_explicit_leaf_mapping_and_raw_mppe_keys() -> anyhow::Result<()> {
    for mapped in [true, false] {
        let dir = tempfile::tempdir()?;
        let db_dir = test_db_dir()?;
        let mut config = crate::tests::minimal_config();
        config.profile = crate::DeploymentProfile::NetworkAaa;
        let realm = &mut config.realms[0];
        let tls = configure(dir.path(), realm, &TLS13, mapped)?;
        // The pinned outer NAS leaf is not the EAP user leaf.
        let pki = issue_pki("localhost")?;
        let [Identity(ca, _), _, peer] = &pki;
        let probe = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).await?;
        let addr = probe.local_addr()?;
        configure_radsec_only(dir.path(), realm, addr, &pki, None)?;
        realm.protocols.network_aaa.radius_tls_profile = RadiusTlsProfile::RadiusV11;
        let repo = provision_repo(db_dir.path(), realm).await?;
        drop(probe);
        let listeners = crate::start_network_aaa_listeners(&config, repo).await?;
        let mut stream = connect_with_tls(addr, ca, peer, &TLS13, Some(b"radius/1.1")).await?;
        if mapped {
            let invalid_state = request_v11(USER, 7, Some(&[0]), IDENTITY, false)?;
            assert_v11_protocol_error(&mut stream, &invalid_state, 404).await?;

            // Reserve the only EAP session; the driver will replay this same start.
            let first = request_v11(USER, 3, None, IDENTITY, false)?;
            let reply = exchange_tls(&mut stream, &first).await?;
            assert_eq!(
                verify_v11(&first, &reply)?.code,
                RadiusCode::AccessChallenge
            );
            let next = request_v11(USER, 8, None, IDENTITY, false)?;
            assert_v11_protocol_error(&mut stream, &next, 506).await?;
        }
        drive_eap_tls(
            tls,
            &TLS13,
            mapped,
            RadiusTlsProfile::RadiusV11,
            async |wire| exchange_tls(&mut stream, wire).await,
        )
        .await?;
        for listener in listeners {
            listener.send(()).ok();
        }
    }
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
    configure_radsec_only(
        dir.path(),
        realm,
        addr,
        &pki,
        Some(std::str::from_utf8(SECRET)?),
    )?;
    let repo = provision_repo(db_dir.path(), realm).await?;
    drop(probe);
    let listeners = crate::start_network_aaa_listeners(&config, repo).await?;
    let mut stream = connect(addr, ca, peer).await?;
    let non_eap = request(1, None, &[]);
    assert_eq!(
        verify(&non_eap, &exchange_tls(&mut stream, &non_eap).await?)?.code,
        RadiusCode::AccessReject,
    );
    drive_eap_tls(tls, &TLS13, true, RadiusTlsProfile::Rfc6614, async |wire| {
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
        Some((udp, SECRET.to_vec())),
        authorizer.clone(),
        repo,
        Some(rx),
        udp_shutdown,
    ));
    let server = tokio::spawn(serve_radsec(
        config,
        tcp,
        Some(SECRET.to_vec()),
        false,
        false,
        authorizer,
        Some(tx),
        accepting_accounting_sink(),
        tls_shutdown,
    ));
    let mut a = connect(addr, ca, peer_a).await?;
    let mut b = connect(addr, ca, &peer_b).await?;
    let mut first_accept = None;
    let terminal = drive_eap_tls(tls, &TLS13, true, RadiusTlsProfile::Rfc6614, async |wire| {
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
        Some(SECRET.to_vec()),
        false,
        false,
        Arc::new(|_, _, _| RadiusAccessDecision::Reject {
            reply_message: "unused".into(),
        }),
        None,
        accepting_accounting_sink(),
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
        Some(SECRET.to_vec()),
        false,
        false,
        Arc::new(|_, _, _| RadiusAccessDecision::Reject {
            reply_message: "unused".into(),
        }),
        None,
        accepting_accounting_sink(),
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
            Some(SECRET.to_vec()),
            false,
            false,
            Arc::new(|_, _, _| RadiusAccessDecision::Reject {
                reply_message: "test policy".into(),
            }),
            None,
            accepting_accounting_sink(),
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

fn accounting_request(id: u8) -> Vec<u8> {
    use qid_network::radius_attrs::{ACCT_SESSION_ID, ACCT_STATUS_TYPE};
    let mut wire = encode_radius_packet(&RadiusPacket {
        code: RadiusCode::AccountingRequest,
        identifier: id,
        authenticator: [0; 16],
        attributes: vec![
            RadiusAttribute {
                kind: ACCT_STATUS_TYPE,
                value: &1u32.to_be_bytes(),
            },
            RadiusAttribute {
                kind: ACCT_SESSION_ID,
                value: b"test-session",
            },
        ],
    });
    let mut hash = Md5::new();
    hash.update(&wire[..4]);
    hash.update([0u8; 16]);
    hash.update(&wire[20..]);
    hash.update(SECRET);
    let authenticator: [u8; 16] = hash.finalize().into();
    wire[4..20].copy_from_slice(&authenticator);
    wire
}

fn verify_accounting_response<'a>(
    request: &[u8],
    response: &'a [u8],
) -> anyhow::Result<RadiusPacket<'a>> {
    let packet = parse_radius_packet(response)?;
    ensure!(packet.code == RadiusCode::AccountingResponse);
    ensure!(packet.identifier == request[1]);
    ensure!(packet.attributes.is_empty());
    let mut signed = response.to_vec();
    signed[4..20].copy_from_slice(&request[4..20]);
    let mut hash = Md5::new();
    hash.update(&signed);
    hash.update(SECRET);
    ensure!(packet.authenticator == <[u8; 16]>::from(hash.finalize()));
    Ok(packet)
}

#[tokio::test]
async fn radsec_accounting_over_tls_respects_enable_flag() -> anyhow::Result<()> {
    let mut config = crate::tests::minimal_config();
    let realm = &mut config.realms[0];
    let pki = issue_pki("localhost")?;
    let [Identity(ca, _), _, mapped] = &pki;
    let request = accounting_request(7);

    let tcp = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).await?;
    let addr = tcp.local_addr()?;
    let tls = transport_config(addr, &pki, realm, &[mapped])?;
    let (stop, shutdown) = oneshot::channel();
    let server = tokio::spawn(serve_radsec(
        tls,
        tcp,
        Some(SECRET.to_vec()),
        true,
        false,
        Arc::new(|_, _, _| RadiusAccessDecision::Reject {
            reply_message: "unused".into(),
        }),
        None,
        accepting_accounting_sink(),
        shutdown,
    ));
    let mut stream = connect(addr, ca, mapped).await?;
    verify_accounting_response(&request, &exchange_tls(&mut stream, &request).await?)?;
    stop.send(()).ok();
    server.await??;

    let tcp = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).await?;
    let addr = tcp.local_addr()?;
    let tls = transport_config(addr, &pki, realm, &[mapped])?;
    let (stop, shutdown) = oneshot::channel();
    let server = tokio::spawn(serve_radsec(
        tls,
        tcp,
        Some(SECRET.to_vec()),
        false,
        false,
        Arc::new(|_, _, _| RadiusAccessDecision::Reject {
            reply_message: "unused".into(),
        }),
        None,
        accepting_accounting_sink(),
        shutdown,
    ));
    let mut stream = connect(addr, ca, mapped).await?;
    timeout(IO_TIMEOUT, stream.write_all(&request)).await??;
    let mut byte = [0];
    assert!(!matches!(
        timeout(IO_TIMEOUT, stream.read(&mut byte)).await?,
        Ok(1)
    ));
    stop.send(()).ok();
    server.await??;
    Ok(())
}

fn accounting_v11_request(token: [u8; 4]) -> anyhow::Result<Vec<u8>> {
    use qid_network::radius_attrs::ACCT_SESSION_ID;
    Ok(encode_radius_v11_packet(&RadiusV11Packet {
        code: RadiusCode::AccountingRequest,
        token,
        attributes: vec![
            RadiusAttribute {
                kind: attrs::PROXY_STATE,
                value: b"first-proxy",
            },
            RadiusAttribute {
                kind: ACCT_SESSION_ID,
                value: b"test-session",
            },
            RadiusAttribute {
                kind: attrs::PROXY_STATE,
                value: b"second-proxy",
            },
        ],
    })?)
}

#[tokio::test]
async fn radsec_v11_accounting_respects_enable_flag() -> anyhow::Result<()> {
    for enabled in [true, false] {
        let mut config = crate::tests::minimal_config();
        let realm = &mut config.realms[0];
        realm.protocols.network_aaa.radius_tls_profile = RadiusTlsProfile::RadiusV11;
        let pki = issue_pki("localhost")?;
        let [Identity(ca, _), _, mapped] = &pki;
        let tcp = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).await?;
        let addr = tcp.local_addr()?;
        let tls = transport_config(addr, &pki, realm, &[mapped])?;
        let (stop, shutdown) = oneshot::channel();
        let server = tokio::spawn(serve_radsec(
            tls,
            tcp,
            None,
            enabled,
            false,
            Arc::new(|_, _, _| RadiusAccessDecision::Reject {
                reply_message: "unused".into(),
            }),
            None,
            accepting_accounting_sink(),
            shutdown,
        ));
        let mut stream = connect_with_tls(addr, ca, mapped, &TLS13, Some(b"radius/1.1")).await?;
        let request = accounting_v11_request([0x11, 0x22, 0x33, 0x44])?;
        if enabled {
            let response = exchange_tls(&mut stream, &request).await?;
            assert_eq!(response[0], RadiusCode::AccountingResponse.as_byte());
            let packet = verify_v11(&request, &response)?;
            assert_eq!(packet.code, RadiusCode::AccountingResponse);
            let proxy_state = packet
                .attributes
                .iter()
                .filter(|attribute| attribute.kind == attrs::PROXY_STATE)
                .map(|attribute| attribute.value.to_vec())
                .collect::<Vec<_>>();
            assert_eq!(
                proxy_state,
                vec![b"first-proxy".to_vec(), b"second-proxy".to_vec()]
            );
            assert!(
                packet
                    .attributes
                    .iter()
                    .all(|attribute| attribute.kind == attrs::PROXY_STATE)
            );
        } else {
            assert_v11_protocol_error(&mut stream, &request, 405).await?;
        }
        stop.send(()).ok();
        server.await??;
    }
    Ok(())
}

fn coa_tls_request(code: RadiusCode, id: u8) -> Vec<u8> {
    let mut wire = encode_radius_packet(&RadiusPacket {
        code,
        identifier: id,
        authenticator: [0; 16],
        attributes: vec![
            RadiusAttribute {
                kind: attrs::PROXY_STATE,
                value: b"proxy",
            },
            RadiusAttribute {
                kind: attrs::STATE,
                value: b"opaque state",
            },
            RadiusAttribute {
                kind: attrs::USER_NAME,
                value: b"alice",
            },
        ],
    });
    let mut hash = Md5::new();
    hash.update(&wire[..4]);
    hash.update([0u8; 16]);
    hash.update(&wire[20..]);
    hash.update(SECRET);
    let authenticator: [u8; 16] = hash.finalize().into();
    wire[4..20].copy_from_slice(&authenticator);
    wire
}

fn verify_coa_nak_response<'a>(
    code: RadiusCode,
    request: &[u8],
    response: &'a [u8],
) -> anyhow::Result<RadiusPacket<'a>> {
    let packet = parse_radius_packet(response)?;
    ensure!(packet.code == code);
    ensure!(packet.identifier == request[1]);
    ensure!(
        packet
            .attributes
            .iter()
            .all(|attr| attr.kind != attrs::USER_NAME)
    );
    let mut signed = response.to_vec();
    signed[4..20].copy_from_slice(&request[4..20]);
    let mut hash = Md5::new();
    hash.update(&signed);
    hash.update(SECRET);
    ensure!(packet.authenticator == <[u8; 16]>::from(hash.finalize()));
    Ok(packet)
}

#[tokio::test]
async fn radsec_coa_over_tls_respects_enable_flag() -> anyhow::Result<()> {
    for (request_code, nak_code, preserves_state) in [
        (RadiusCode::CoARequest, RadiusCode::CoANAK, true),
        (
            RadiusCode::DisconnectRequest,
            RadiusCode::DisconnectNAK,
            false,
        ),
    ] {
        let mut config = crate::tests::minimal_config();
        let realm = &mut config.realms[0];
        let pki = issue_pki("localhost")?;
        let [Identity(ca, _), _, mapped] = &pki;
        let coa_request = coa_tls_request(request_code, 7);

        let tcp = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).await?;
        let addr = tcp.local_addr()?;
        let tls = transport_config(addr, &pki, realm, &[mapped])?;
        let (stop, shutdown) = oneshot::channel();
        let server = tokio::spawn(serve_radsec(
            tls,
            tcp,
            Some(SECRET.to_vec()),
            false,
            true,
            Arc::new(|_, _, _| RadiusAccessDecision::Reject {
                reply_message: "unused".into(),
            }),
            None,
            accepting_accounting_sink(),
            shutdown,
        ));
        let mut stream = connect(addr, ca, mapped).await?;
        let coa_response = exchange_tls(&mut stream, &coa_request).await?;
        let packet = verify_coa_nak_response(nak_code, &coa_request, &coa_response)?;
        let kinds: Vec<u8> = packet.attributes.iter().map(|attr| attr.kind).collect();
        if preserves_state {
            ensure!(kinds == vec![attrs::PROXY_STATE, attrs::STATE, attrs::ERROR_CAUSE]);
            ensure!(packet.attributes[1].value == b"opaque state");
        } else {
            ensure!(kinds == vec![attrs::PROXY_STATE, attrs::ERROR_CAUSE]);
        }
        ensure!(packet.attributes[0].value == b"proxy");
        ensure!(
            packet
                .attributes
                .iter()
                .find(|attr| attr.kind == attrs::ERROR_CAUSE)
                .map(|attr| attr.value)
                == Some(406u32.to_be_bytes().as_slice())
        );
        stop.send(()).ok();
        server.await??;

        let tcp = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).await?;
        let addr = tcp.local_addr()?;
        let tls = transport_config(addr, &pki, realm, &[mapped])?;
        let (stop, shutdown) = oneshot::channel();
        let server = tokio::spawn(serve_radsec(
            tls,
            tcp,
            Some(SECRET.to_vec()),
            false,
            false,
            Arc::new(|_, _, _| RadiusAccessDecision::Reject {
                reply_message: "unused".into(),
            }),
            None,
            accepting_accounting_sink(),
            shutdown,
        ));
        let mut stream = connect(addr, ca, mapped).await?;
        timeout(IO_TIMEOUT, stream.write_all(&coa_request)).await??;
        // Disabled CoA is silently dropped: no response bytes arrive, so the
        // read must time out rather than return data or EOF.
        let mut byte = [0];
        assert!(
            timeout(Duration::from_secs(1), stream.read(&mut byte))
                .await
                .is_err(),
            "disabled CoA must not answer"
        );
        // The dropped CoA packet must not close the connection: a following
        // Access-Request on the same stream is still answered.
        let probe = request(10, None, &[]);
        let probe_response = exchange_tls(&mut stream, &probe).await?;
        ensure!(parse_radius_packet(&probe_response)?.code == RadiusCode::AccessReject);
        stop.send(()).ok();
        server.await??;
    }
    Ok(())
}

#[tokio::test]
async fn radsec_v11_coa_returns_unsupported_service() -> anyhow::Result<()> {
    for code in [RadiusCode::CoARequest, RadiusCode::DisconnectRequest] {
        let mut config = crate::tests::minimal_config();
        let realm = &mut config.realms[0];
        realm.protocols.network_aaa.radius_tls_profile = RadiusTlsProfile::RadiusV11;
        let pki = issue_pki("localhost")?;
        let [Identity(ca, _), _, mapped] = &pki;
        let tcp = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).await?;
        let addr = tcp.local_addr()?;
        let tls = transport_config(addr, &pki, realm, &[mapped])?;
        let (stop, shutdown) = oneshot::channel();
        let server = tokio::spawn(serve_radsec(
            tls,
            tcp,
            None,
            false,
            false,
            Arc::new(|_, _, _| RadiusAccessDecision::Reject {
                reply_message: "unused".into(),
            }),
            None,
            accepting_accounting_sink(),
            shutdown,
        ));
        let mut stream = connect_with_tls(addr, ca, mapped, &TLS13, Some(b"radius/1.1")).await?;
        let request = encode_radius_v11_packet(&RadiusV11Packet {
            code,
            token: [0x11, 0x22, 0x33, 0x44],
            attributes: vec![RadiusAttribute {
                kind: attrs::PROXY_STATE,
                value: b"proxy",
            }],
        })?;
        assert_v11_protocol_error(&mut stream, &request, 405).await?;
        stop.send(()).ok();
        server.await??;
    }
    Ok(())
}
#[tokio::test]
async fn radsec_accounting_sink_failure_withholds_radsec_response() -> anyhow::Result<()> {
    let mut config = crate::tests::minimal_config();
    let realm = &mut config.realms[0];
    let pki = issue_pki("localhost")?;
    let [Identity(ca, _), _, mapped] = &pki;
    let request = accounting_request(7);
    let tcp = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).await?;
    let addr = tcp.local_addr()?;
    let tls = transport_config(addr, &pki, realm, &[mapped])?;
    let (stop, shutdown) = oneshot::channel();
    let server = tokio::spawn(serve_radsec(
        tls,
        tcp,
        Some(SECRET.to_vec()),
        true,
        false,
        Arc::new(|_, _, _| RadiusAccessDecision::Reject {
            reply_message: "unused".into(),
        }),
        None,
        failing_accounting_sink(),
        shutdown,
    ));
    let mut stream = connect(addr, ca, mapped).await?;
    timeout(IO_TIMEOUT, stream.write_all(&request)).await??;
    // Sink failure propagates as Err, so the TLS dispatch sends no reply bytes:
    // the stream either closes (EOF) or stays silent, but never carries an
    // Accounting-Response.
    let mut byte = [0];
    assert!(
        !matches!(timeout(IO_TIMEOUT, stream.read(&mut byte)).await?, Ok(1)),
        "failing sink must withhold the RadSec ACK"
    );
    stop.send(()).ok();
    server.await??;
    Ok(())
}

#[tokio::test]
async fn radsec_v11_accounting_sink_failure_returns_506() -> anyhow::Result<()> {
    let mut config = crate::tests::minimal_config();
    let realm = &mut config.realms[0];
    realm.protocols.network_aaa.radius_tls_profile = RadiusTlsProfile::RadiusV11;
    let pki = issue_pki("localhost")?;
    let [Identity(ca, _), _, mapped] = &pki;
    let tcp = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).await?;
    let addr = tcp.local_addr()?;
    let tls = transport_config(addr, &pki, realm, &[mapped])?;
    let (stop, shutdown) = oneshot::channel();
    let server = tokio::spawn(serve_radsec(
        tls,
        tcp,
        None,
        true,
        false,
        Arc::new(|_, _, _| RadiusAccessDecision::Reject {
            reply_message: "unused".into(),
        }),
        None,
        failing_accounting_sink(),
        shutdown,
    ));
    let mut stream = connect_with_tls(addr, ca, mapped, &TLS13, Some(b"radius/1.1")).await?;
    let request = accounting_v11_request([0x11, 0x22, 0x33, 0x44])?;
    assert_v11_protocol_error(&mut stream, &request, 506).await?;
    stop.send(()).ok();
    server.await??;
    Ok(())
}
