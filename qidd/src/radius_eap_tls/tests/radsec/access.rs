use super::*;

#[tokio::test]
async fn radsec_requires_pinned_leaves_and_authorizes_non_eap() -> anyhow::Result<()> {
    let db_dir = test_db_dir()?;
    let mut config = crate::tests::minimal_config();
    let realm = &mut config.realms[0];
    let repo = provision_repo(db_dir.path(), realm).await?;
    let authorizer = crate::build_radius_authorizer(repo.clone(), &realm.id, false);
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
    repo.delete_user("alice", Some(&realm.id)).await?;
    let later = request(12, None, &[]);
    assert_eq!(
        verify(&later, &exchange_tls(&mut stream, &later).await?)?.code,
        RadiusCode::AccessReject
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
    crate::stop_network_aaa_listeners(listeners).await;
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
        crate::stop_network_aaa_listeners(listeners).await;
    }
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
    crate::stop_network_aaa_listeners(listeners).await;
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
    let authorizer = crate::build_radius_authorizer(repo.clone(), &realm.id, true);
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
