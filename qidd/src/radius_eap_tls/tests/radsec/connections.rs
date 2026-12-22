use super::*;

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
        reject_access(),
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
        reject_access(),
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
            reject_access(),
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
